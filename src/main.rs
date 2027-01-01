use anyhow::{Context, Result, ensure};
use bw_agent::{config::Paths, daemon, ipc, platform, service, ssh, vault::LoginChallenge};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[cfg(test)]
mod login_tests;

#[derive(Parser)]
#[command(version, about = "Headless Bitwarden vault client and SSH agent")]
struct Cli {
    /// Isolated application root (config, encrypted cache and sockets).
    #[arg(long, global = true, env = "BW_AGENT_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in with master password; prompts for TOTP or new-device email verification.
    Login {
        email: String,
        #[arg(long, default_value = "us")]
        server: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        totp: bool,
        /// Securely prompt for a new-device email code (not email two-factor login).
        #[arg(long)]
        email_code: bool,
    },
    Logout,
    /// Unlock with a terminal password, or the enrolled system method.
    Unlock {
        #[arg(long, conflicts_with = "system")]
        password_stdin: bool,
        #[arg(long)]
        system: bool,
    },
    Lock,
    Status,
    Sync,
    #[command(subcommand)]
    Item(ItemCommand),
    #[command(subcommand)]
    SshKey(SshKeyCommand),
    #[command(subcommand)]
    Agent(AgentCommand),
    #[command(subcommand)]
    Approvals(ApprovalsCommand),
    #[command(subcommand)]
    Keyring(KeyringCommand),
    #[command(subcommand)]
    Config(ConfigCommand),
    #[command(subcommand)]
    Daemon(DaemonCommand),
    #[command(subcommand)]
    Service(ServiceCommand),
    /// Inspect platform capabilities without retrieving stored secrets.
    Doctor {
        /// Perform one explicit system-authentication challenge.
        #[arg(long)]
        authenticate: bool,
        /// Write, read and delete a synthetic credential in the supported OS keyring.
        #[arg(long)]
        test_keyring: bool,
    },
}

#[derive(Subcommand)]
enum ItemCommand {
    List {
        query: Option<String>,
        #[arg(long)]
        deleted: bool,
    },
    Get {
        id: String,
        #[arg(long)]
        reveal: bool,
        /// Select a field, e.g. login.password (explicitly reveals it).
        #[arg(long)]
        field: Option<String>,
    },
    /// Read a Bitwarden item object from a file or '-' for stdin.
    Create {
        #[arg(long, default_value = "-")]
        json_file: PathBuf,
    },
    /// Read changed fields from a file or '-' for stdin.
    Edit {
        id: String,
        #[arg(long, default_value = "-")]
        json_file: PathBuf,
    },
    /// Move an item to the server's recycle bin.
    Delete {
        id: String,
    },
    Restore {
        id: String,
    },
}

#[derive(Subcommand)]
enum SshKeyCommand {
    /// Generate a key and save it as a vault item (agent visibility remains opt-in).
    Generate {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "ed25519")]
        algorithm: String,
    },
    /// Import an OpenSSH private key into the vault.
    Import {
        path: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        passphrase: bool,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Print the SSH_AUTH_SOCK shell assignment; evaluate it in your shell.
    Env {
        #[arg(long, value_parser = ["bash", "zsh", "fish"], default_value = "zsh")]
        shell: String,
    },
    #[command(subcommand)]
    Keys(KeysCommand),
}

#[derive(Subcommand)]
enum KeysCommand {
    List,
    Enable { id: String },
    Disable { id: String },
}
#[derive(Subcommand)]
enum ApprovalsCommand {
    List,
    Watch,
    Approve { id: String },
    Deny { id: String },
}
#[derive(Subcommand)]
enum KeyringCommand {
    /// Save an unlock key, requiring an already unlocked vault.
    Enroll {
        #[arg(long, value_parser = ["system", "auto"], default_value = "system")]
        mode: String,
    },
    Remove,
}
#[derive(Subcommand)]
enum ConfigCommand {
    Get,
    Set { key: String, value: String },
}
#[derive(Subcommand)]
enum DaemonCommand {
    Run,
    Start,
    Stop,
    Status,
}
#[derive(Subcommand)]
enum ServiceCommand {
    Install,
    Uninstall,
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(io::stderr)
        .init();
    let cli = Cli::parse();
    #[cfg(target_os = "macos")]
    let cocoa_daemon = matches!(&cli.command, Command::Daemon(DaemonCommand::Run));
    let future = execute(cli);
    #[cfg(target_os = "macos")]
    let result = if cocoa_daemon {
        platform::run_with_main_loop(future)
    } else {
        run(future)
    };
    #[cfg(not(target_os = "macos"))]
    let result = run(future);
    if let Err(error) = result {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run(future: impl std::future::Future<Output = Result<()>>) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(future)
}

async fn execute(cli: Cli) -> Result<()> {
    let paths = Paths::new(cli.data_dir.as_deref())?;
    let result = match cli.command {
        Command::Daemon(DaemonCommand::Run) => return daemon::run(paths).await,
        Command::Daemon(DaemonCommand::Start) => daemon::start(&paths,cli.data_dir.as_deref()).await?,
        Command::Daemon(DaemonCommand::Stop) => ipc::call(&paths,"stop",json!({})).await?,
        Command::Daemon(DaemonCommand::Status) | Command::Status => ipc::call(&paths,"status",json!({})).await?,
        Command::Doctor {authenticate,test_keyring} => {
            let platform = platform::doctor().await;
            let status = ipc::call(&paths,"status",json!({})).await.ok();
            let mut report=json!({"platform":platform,"daemon":status,"paths":{"data":paths.data,"config":paths.config,"runtime":paths.runtime}});
            if test_keyring {report["keyring_probe"]=keyring_probe().await?;}
            if authenticate {report["authentication_probe"]=json!({"authorized":platform::authenticate("Verify bw-agent system authentication").await?});}
            report
        },
        Command::Service(command) => {
            ensure!(cli.data_dir.is_none(),"Service installation uses the default application paths; omit --data-dir");
            let home = directories::BaseDirs::new().context("Cannot determine the current user's home")?.home_dir().to_path_buf();
            match command { ServiceCommand::Install => json!({"installed":service::install(&paths,&std::env::current_exe()?,&home).await?}), ServiceCommand::Uninstall => {platform::service_uninstall(&home).await?;json!({"uninstalled":true})} }
        },
        Command::Login {email,server,password_stdin,totp,email_code} => {
            daemon::start(&paths,cli.data_dir.as_deref()).await?;
            let password = password_input(password_stdin)?;
            let totp = if totp {Some(verification_input(LoginChallenge::Totp)?)} else {None};
            let new_device_otp = if email_code {Some(verification_input(LoginChallenge::NewDevice)?)} else {None};
            login_with_prompts(&paths, LoginInput { email: &email, server: &server, password, totp, new_device_otp }, io::stdin().is_terminal(), verification_input).await?
        },
        Command::Unlock {password_stdin,system} => {
            let password=if system {None} else {Some(password_input(password_stdin)?)};
            ipc::call(&paths,"unlock",json!({"password":password.as_deref().map(String::as_str)})).await?
        },
        Command::Logout => ipc::call(&paths,"logout",json!({})).await?,
        Command::Lock => ipc::call(&paths,"lock",json!({})).await?,
        Command::Sync => ipc::call(&paths,"sync",json!({})).await?,
        Command::Item(command) => match command {
            ItemCommand::List {query,deleted} => ipc::call(&paths,"item.list",json!({"query":query,"deleted":deleted})).await?,
            ItemCommand::Get {id,reveal,field} => {
                let mut item=ipc::call(&paths,"item.get",json!({"id":id,"reveal":reveal || field.is_some()})).await?;
                if let Some(field)=field {
                    let pointer=if field.starts_with('/') {field} else {format!("/{}",field.split('.').map(|p| p.replace('~',"~0").replace('/',"~1")).collect::<Vec<_>>().join("/"))};
                    let selected=item.pointer(&pointer).cloned().context("Field does not exist")?;ipc::wipe_value(&mut item);selected
                }else{item}
            },
            ItemCommand::Create {json_file} => ipc::call(&paths,"item.create",json!({"item":read_json(&json_file)?})).await?,
            ItemCommand::Edit {id,json_file} => ipc::call(&paths,"item.edit",json!({"id":id,"patch":read_json(&json_file)?})).await?,
            ItemCommand::Delete {id} => ipc::call(&paths,"item.delete",json!({"id":id})).await?,
            ItemCommand::Restore {id} => ipc::call(&paths,"item.restore",json!({"id":id})).await?,
        },
        Command::SshKey(command) => {
            let (mut item,name)=match command {
                SshKeyCommand::Generate {name,algorithm} => (tokio::task::spawn_blocking(move || ssh::generate_key(&algorithm)).await??,name),
                SshKeyCommand::Import {path,name,passphrase} => {
                    let pem=read_text(&path)?;let passphrase=if passphrase {Some(Zeroizing::new(rpassword::prompt_password("Private key passphrase: ")?))}else{None};
                    (tokio::task::spawn_blocking(move || ssh::import_key(&pem,passphrase.as_deref().map(String::as_str))).await??,name)
                },
            };
            item["name"]=Value::String(name);ipc::call(&paths,"item.create",json!({"item":item})).await?
        },
        Command::Agent(command) => match command {
            AgentCommand::Env {shell} => {
                let path=paths.ssh_socket().to_string_lossy().replace('\'',"'\\''");
                if shell=="fish" {println!("set -gx SSH_AUTH_SOCK '{path}';");}else{println!("export SSH_AUTH_SOCK='{path}';");}
                return Ok(());
            },
            AgentCommand::Keys(command) => match command {KeysCommand::List=>ipc::call(&paths,"agent.keys",json!({})).await?,KeysCommand::Enable{id}=>ipc::call(&paths,"agent.enable",json!({"id":id})).await?,KeysCommand::Disable{id}=>ipc::call(&paths,"agent.disable",json!({"id":id})).await?},
        },
        Command::Approvals(command) => match command {
            ApprovalsCommand::List=>ipc::call(&paths,"approvals.list",json!({})).await?,
            ApprovalsCommand::Approve{id}=>ipc::call(&paths,"approvals.decide",json!({"id":id,"allow":true})).await?,
            ApprovalsCommand::Deny{id}=>ipc::call(&paths,"approvals.decide",json!({"id":id,"allow":false})).await?,
            ApprovalsCommand::Watch=>return watch_approvals(&paths).await,
        },
        Command::Keyring(command)=>match command {KeyringCommand::Enroll{mode}=>ipc::call(&paths,"keyring.enroll",json!({"mode":mode})).await?,KeyringCommand::Remove=>ipc::call(&paths,"keyring.remove",json!({})).await?},
        Command::Config(command)=>match command {ConfigCommand::Get=>ipc::call(&paths,"config.get",json!({})).await?,ConfigCommand::Set{key,value}=>ipc::call(&paths,"config.set",json!({"key":key,"value":serde_json::from_str::<Value>(&value).unwrap_or(Value::String(value))})).await?},
    };
    let mut result = result;
    print_result(&result, cli.json)?;
    ipc::wipe_value(&mut result);
    Ok(())
}

struct LoginInput<'a> {
    email: &'a str,
    server: &'a str,
    password: Zeroizing<String>,
    totp: Option<Zeroizing<String>>,
    new_device_otp: Option<Zeroizing<String>>,
}

async fn login_with_prompts(
    paths: &Paths,
    mut input: LoginInput<'_>,
    interactive: bool,
    mut prompt: impl FnMut(LoginChallenge) -> Result<Zeroizing<String>>,
) -> Result<Value> {
    loop {
        let error = match ipc::call(
            paths,
            "login",
            json!({
                "email": input.email, "server": input.server,
                "password": input.password.as_str(),
                "totp": input.totp.as_deref().map(String::as_str),
                "new_device_otp": input.new_device_otp.as_deref().map(String::as_str),
            }),
        )
        .await
        {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let challenge = error
            .downcast_ref::<ipc::RpcError>()
            .and_then(|error| LoginChallenge::from_code(&error.code));
        let Some(challenge) = challenge.filter(|_| interactive) else {
            return Err(error);
        };
        let code = match challenge {
            LoginChallenge::Totp => &mut input.totp,
            LoginChallenge::NewDevice => &mut input.new_device_otp,
        };
        // Each challenge is answered at most once. Invalid or expired codes
        // must not cause an unbounded login/retry loop or repeated email sends.
        if code.is_some() {
            return Err(error.context("verification code was not accepted; retry login"));
        }
        let answer = prompt(challenge)?;
        ensure!(
            !answer.trim().is_empty(),
            "Verification code must not be empty"
        );
        *code = Some(answer);
    }
}

fn verification_input(challenge: LoginChallenge) -> Result<Zeroizing<String>> {
    let prompt = match challenge {
        LoginChallenge::Totp => "TOTP code: ",
        LoginChallenge::NewDevice => {
            "New device verification: enter the code sent to your Bitwarden account email: "
        }
    };
    let value = Zeroizing::new(rpassword::prompt_password(prompt)?);
    let code = Zeroizing::new(value.trim().to_owned());
    ensure!(!code.is_empty(), "Verification code must not be empty");
    Ok(code)
}

fn password_input(stdin: bool) -> Result<Zeroizing<String>> {
    if stdin {
        let mut secret = Zeroizing::new(String::new());
        io::stdin()
            .take(1024 * 1024 + 1)
            .read_to_string(&mut secret)?;
        ensure!(secret.len() <= 1024 * 1024, "Password input is too large");
        while secret.ends_with('\n') || secret.ends_with('\r') {
            secret.pop();
        }
        ensure!(!secret.is_empty(), "Password must not be empty");
        Ok(secret)
    } else {
        Ok(Zeroizing::new(rpassword::prompt_password(
            "Master password: ",
        )?))
    }
}

fn read_text(path: &Path) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    let mut source: Box<dyn Read> = if path == Path::new("-") {
        Box::new(io::stdin())
    } else {
        Box::new(std::fs::File::open(path)?)
    };
    source
        .by_ref()
        .take(16 * 1024 * 1024 + 1)
        .read_to_string(&mut text)?;
    ensure!(
        text.len() <= 16 * 1024 * 1024,
        "Input is larger than 16 MiB"
    );
    Ok(text)
}
fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_str(&read_text(path)?).context("Invalid JSON input")
}
fn print_result(value: &Value, json_output: bool) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if !json_output && let Value::String(value) = value {
        writeln!(stdout, "{value}")?;
        return Ok(());
    }
    serde_json::to_writer_pretty(&mut stdout, value)?;
    writeln!(stdout)?;
    Ok(())
}
async fn watch_approvals(paths: &Paths) -> Result<()> {
    ensure!(
        io::stdin().is_terminal(),
        "approvals watch requires a terminal; use list/approve/deny for scripts"
    );
    loop {
        let pending = ipc::call(paths, "approvals.list", json!({})).await?;
        for request in pending.as_array().context("Invalid approvals response")? {
            print_result(request, true)?;
            eprint!("Approve this request? [y/N] ");
            io::stderr().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            let allow = answer.trim().eq_ignore_ascii_case("y");
            let id = request
                .get("id")
                .and_then(Value::as_str)
                .context("Missing request ID")?;
            if let Err(e) =
                ipc::call(paths, "approvals.decide", json!({"id":id,"allow":allow})).await
            {
                eprintln!("{e}");
            }
        }
        tokio::select! {_ = tokio::signal::ctrl_c()=>return Ok(()),_=tokio::time::sleep(Duration::from_millis(300))=>{}}
    }
}

async fn keyring_probe() -> Result<Value> {
    let probe = uuid::Uuid::new_v4().to_string();
    let server = format!("https://keyring-probe-{probe}.invalid");
    let account = "synthetic-diagnostic-credential";
    let secret = Zeroizing::new(
        (0..4)
            .flat_map(|_| *uuid::Uuid::new_v4().as_bytes())
            .collect::<Vec<_>>(),
    );
    platform::keyring_write(&server, account, &secret).await?;
    let read = platform::keyring_read(&server, account, platform::ReadMode::Automatic).await;
    // Always attempt cleanup, including when the round-trip read is denied.
    let removed = platform::keyring_delete(&server, account).await;
    removed.with_context(|| {
        format!(
            "Could not remove synthetic keyring probe {}; remove this diagnostic item manually",
            platform::credential_id(&server, account)
        )
    })?;
    let restored = read?.context("Synthetic keyring credential disappeared")?;
    ensure!(
        *restored == *secret,
        "Keyring round trip returned different bytes"
    );
    Ok(json!({"round_trip":true,"synthetic_credential_deleted":true}))
}
