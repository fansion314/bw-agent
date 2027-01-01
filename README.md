# bw-agent

纯 Rust、无界面的 Bitwarden 个人密码库客户端和 SSH agent。目标平台为 macOS ARM64、Linux x86_64，应用 ID 为 `world.fansionia.bw-agent`，许可证为 GPL-3.0-only。

## 使用入口

- [GitHub 正式发行版 v0.1.0](https://github.com/fansion314/bw-agent/releases/tag/v0.1.0)
- [完整使用与配置手册](docs/usage.zh-CN.md)：安装、登录、密码库管理、SSH/Git、解锁和授权模式、后台服务、代理、排错。
- [配置项速查](docs/usage.zh-CN.md#配置项速查)：默认值、可选值及修改方式。
- [常见问题](docs/usage.zh-CN.md#常见问题)：已登录但同步失败、旧 daemon、TLS 错误、SSH 无密钥或审批超时。

## 安装

Arch Linux x86_64 先按[软件包仓库说明](https://github.com/fansion314/packages#arch-linux--cachyos直接用-pacman)配置 `fansionia` 仓库，再执行 `sudo pacman -Syu fansionia/bw-agent`。也可配置该仓库的 paru 配方源后，选择 `paru -S bw-agent` 或 `paru -S bw-agent-bin`。

Apple Silicon Mac 需要 macOS 15 或更高版本。首次安装时，从下面的 GitHub 主源和 CNB 镜像中任选一个。

```sh
brew tap fansionia/tap https://github.com/fansion314/packages.git
# 或 brew tap fansionia/tap https://cnb.cool/fansionia/packages
brew install fansionia/tap/bw-agent
```

安装后执行 `bw-agent --version`。升级现有安装或迁移到用户级服务时，参见[后台服务与升级](docs/usage.zh-CN.md#后台服务与升级)。

## 快速开始

以下命令假设 `bw-agent` 已加入 PATH。

```sh
# 首次登录；按提示输入主密码和账号所需的验证码
bw-agent login you@example.com
# EU 账号：bw-agent login you@example.com --server eu

bw-agent status
bw-agent item list

# 从密码库选择 SSH 密钥，只有显式启用的密钥会提供给 SSH
bw-agent agent keys list
bw-agent agent keys enable SSH_ITEM_ID

# bash / zsh；fish 使用下一行的替代命令
eval "$(bw-agent agent env --shell zsh)"
# bw-agent agent env --shell fish | source

ssh-add -L
ssh user@host
```

目标服务器需要预先安装对应公钥。默认每个客户端进程首次签名需要授权；系统认证不可用时，在另一个终端运行 `bw-agent approvals watch`。

**登录与解锁不同：** 登录保存加密会话。已经登录的账号在 daemon 重启或锁库后使用 `unlock`，不必重复 `login` 或 TOTP：

```sh
bw-agent daemon start
bw-agent unlock
bw-agent sync
```

如果返回 `"logged_in": true` 和 `"sync_error"`，登录已成功，处理同步问题后执行 `sync` 即可。

## 常用配置

```sh
bw-agent config get

# 默认：同一密钥、客户端进程及用途的授权缓存 10 分钟
bw-agent config set approval_mode cached
bw-agent config set approval_ttl_seconds 600

# 纯终端审批
bw-agent config set system_approval false
bw-agent approvals watch

# 可选：已解锁时登记系统钥匙串，之后通过系统认证解锁
bw-agent keyring enroll --mode system
# 或选择自动恢复：bw-agent keyring enroll --mode auto

# 由 launchd 或 systemd --user 接管后台服务
bw-agent service install
```

保存到系统密码库的是**解锁密钥**，不是主密码。密码库自动解锁与 SSH 自动授权是独立设置，详见[解锁与签名授权](docs/usage.zh-CN.md#解锁方式与签名授权)。

## 平台支持

macOS 支持普通登录钥匙串和应用层 Touch ID 认证，可使用免费 ad-hoc 签名，无需付费证书、provisioning profile 或 `.app` 包。Linux 使用 KDE KWallet 和可选的 polkit 授权，不修改 PAM/SDDM。

GitHub CI 覆盖 macOS ARM64 与 Linux x86_64 的构建和自动化测试。Touch ID 成功路径、物理锁屏和睡眠、完整 Linux 桌面会话需要在目标系统交互验证。暂不支持组织库管理、附件操作、主密码 reprompt 条目、SSO/FIDO2/API key 登录、邮件两步登录及 agent forwarding 授权。新设备邮件验证码与邮件两步登录不同，前者已支持。

## 从源码构建

需要 Rust stable、C/C++ 编译工具和 OpenSSH。保持已配置的 sccache wrapper 启用：

```sh
cargo build --release --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

从源码手动安装到 macOS 时，可对稳定安装位置中的程序执行 ad-hoc 签名：

```sh
mkdir -p "$HOME/.local/bin"
install -m 0755 target/release/bw-agent "$HOME/.local/bin/bw-agent"
codesign --force --sign - --identifier world.fansionia.bw-agent "$HOME/.local/bin/bw-agent"
codesign --verify --strict "$HOME/.local/bin/bw-agent"
```

真实 SSH 隔离测试需要 `sshd`，只监听临时回环端口，使用临时主机密钥及授权文件：

```sh
cargo test -p ssh_agent --test transport real_ssh_login_authenticates_through_the_agent -- --ignored
```

KWallet provider 测试需要 KWallet 6.30+、`dbus-run-session`、`busctl` 和 `kwallet-query`：

```sh
python3 scripts/test-isolated-kwallet.py /absolute/path/to/bw-agent
```

它使用私有 D-Bus 和临时钱包；`--automatic-test-binary` 可指定 release 库测试可执行文件，以验证预解锁自动读取和锁定拒绝。

## 来源与协议兼容

密码算法来自 Bitwarden `sdk-internal` 的 OSS 组件，固定提交 `5b8443a871c24f7cfadcb0d59775e994b4f8a9cf`。SSH 和加密内存组件来自 `clients` 提交 `2e473d713394daca52d7a54288983c5730c78c6f`。各 vendor 目录包含许可证及来源说明，没有引入商业许可目录。

支持经典 AES-CBC-HMAC 与 V2 个人账户、legacy/blob 混合密码库、PBKDF2/Argon2id、显式 KDF salt、V1→V2 升级和每条目独立密钥。密码库加解密和 V2 账户状态签名验证由固定版本 SDK 实现。

请求使用 `Bitwarden-Client-Version: 2026.10.1`，与固定官方 CLI 参考版本一致，供服务端选择兼容的加密行为；`User-Agent` 使用 bw-agent 自身版本。升级 SDK 或协议实现时需复核此兼容版本并重跑互操作测试。
