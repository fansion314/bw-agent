use super::*;
use tokio::net::UnixListener;

struct Step {
    totp: Option<&'static str>,
    email_code: Option<&'static str>,
    challenge: Option<LoginChallenge>,
}

async fn serve(paths: &Paths, steps: Vec<Step>) -> tokio::task::JoinHandle<()> {
    paths.prepare().unwrap();
    let listener = UnixListener::bind(paths.control_socket()).unwrap();
    tokio::spawn(async move {
        for step in steps {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request: ipc::Request = ipc::read_frame(&mut stream).await.unwrap();
            assert_eq!(request.method, "login");
            assert_eq!(request.params["password"], "synthetic-test-password");
            assert_eq!(request.params["totp"].as_str(), step.totp);
            assert_eq!(request.params["new_device_otp"].as_str(), step.email_code);
            let result = match step.challenge {
                Some(challenge) => Err(anyhow::Error::new(challenge).context("identity login")),
                None => Ok(json!({"logged_in":true})),
            };
            ipc::write_frame(&mut stream, &ipc::Response::result(&request, result))
                .await
                .unwrap();
        }
    })
}

fn input() -> LoginInput<'static> {
    LoginInput {
        email: "test@example.test",
        server: "us",
        password: Zeroizing::new("synthetic-test-password".into()),
        totp: None,
        new_device_otp: None,
    }
}

#[tokio::test]
async fn prompts_for_each_challenge_and_preserves_previous_answers() {
    let dir = tempfile::Builder::new()
        .prefix("bw-login-")
        .tempdir_in("/tmp")
        .unwrap();
    let paths = Paths::new(Some(dir.path())).unwrap();
    let server = serve(
        &paths,
        vec![
            Step {
                totp: None,
                email_code: None,
                challenge: Some(LoginChallenge::Totp),
            },
            Step {
                totp: Some("123456"),
                email_code: None,
                challenge: Some(LoginChallenge::NewDevice),
            },
            Step {
                totp: Some("123456"),
                email_code: Some("654321"),
                challenge: None,
            },
        ],
    )
    .await;
    let mut prompts = Vec::new();
    let result = login_with_prompts(&paths, input(), true, |challenge| {
        prompts.push(challenge);
        Ok(Zeroizing::new(
            match challenge {
                LoginChallenge::Totp => "123456",
                LoginChallenge::NewDevice => "654321",
            }
            .into(),
        ))
    })
    .await
    .unwrap();
    assert_eq!(result["logged_in"], true);
    assert_eq!(prompts, [LoginChallenge::Totp, LoginChallenge::NewDevice]);
    server.await.unwrap();
}

#[tokio::test]
async fn new_device_only_does_not_prompt_for_totp() {
    let dir = tempfile::Builder::new()
        .prefix("bw-login-")
        .tempdir_in("/tmp")
        .unwrap();
    let paths = Paths::new(Some(dir.path())).unwrap();
    let server = serve(
        &paths,
        vec![
            Step {
                totp: None,
                email_code: None,
                challenge: Some(LoginChallenge::NewDevice),
            },
            Step {
                totp: None,
                email_code: Some("654321"),
                challenge: None,
            },
        ],
    )
    .await;
    let result = login_with_prompts(&paths, input(), true, |challenge| {
        assert_eq!(challenge, LoginChallenge::NewDevice);
        Ok(Zeroizing::new("654321".into()))
    })
    .await
    .unwrap();
    assert_eq!(result["logged_in"], true);
    server.await.unwrap();
}

#[tokio::test]
async fn noninteractive_challenge_returns_actionable_error_without_prompting() {
    let dir = tempfile::Builder::new()
        .prefix("bw-login-")
        .tempdir_in("/tmp")
        .unwrap();
    let paths = Paths::new(Some(dir.path())).unwrap();
    let server = serve(
        &paths,
        vec![Step {
            totp: None,
            email_code: None,
            challenge: Some(LoginChallenge::NewDevice),
        }],
    )
    .await;
    let error = login_with_prompts(&paths, input(), false, |_| panic!("must not prompt"))
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<ipc::RpcError>().unwrap().code,
        "new_device_verification_required"
    );
    assert!(error.to_string().contains("--email-code"));
    server.await.unwrap();
}

#[tokio::test]
async fn rejected_verification_code_does_not_retry_forever() {
    let dir = tempfile::Builder::new()
        .prefix("bw-login-")
        .tempdir_in("/tmp")
        .unwrap();
    let paths = Paths::new(Some(dir.path())).unwrap();
    let server = serve(
        &paths,
        vec![
            Step {
                totp: None,
                email_code: None,
                challenge: Some(LoginChallenge::NewDevice),
            },
            Step {
                totp: None,
                email_code: Some("bad-code"),
                challenge: Some(LoginChallenge::NewDevice),
            },
        ],
    )
    .await;
    let mut prompts = 0;
    let error = login_with_prompts(&paths, input(), true, |_| {
        prompts += 1;
        Ok(Zeroizing::new("bad-code".into()))
    })
    .await
    .unwrap_err();
    assert_eq!(prompts, 1);
    assert!(error.to_string().contains("not accepted"));
    server.await.unwrap();
}
