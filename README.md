# bw-agent

纯 Rust、无界面的 Bitwarden 个人密码库客户端和 SSH agent。目标平台为 macOS ARM64、Linux x86_64，应用 ID 为 `world.fansionia.bw-agent`，许可证为 GPL-3.0-only。

## 使用入口

- [完整使用与配置手册](docs/usage.zh-CN.md)：安装、登录、密码库管理、SSH/Git、解锁和授权模式、后台服务、代理、排错。
- [配置项速查](docs/usage.zh-CN.md#配置项速查)：默认值、可选值及修改方式。
- [常见问题](docs/usage.zh-CN.md#常见问题)：已登录但同步失败、旧 daemon、TLS 错误、SSH 无密钥或审批超时。

## 快速开始

以下命令假设 `bw-agent` 已加入 PATH。直接使用工作区二进制时，将命令中的 `bw-agent` 替换为 `./artifacts/macos-arm64/bw-agent`。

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

# 使用稳定的安装路径后，安装用户级后台服务
bw-agent service install
```

保存到系统密码库的是**解锁密钥**，不是主密码。密码库自动解锁与 SSH 自动授权是独立设置，详见[解锁与签名授权](docs/usage.zh-CN.md#解锁方式与签名授权)。

## 平台与验证范围

macOS 支持普通登录钥匙串和应用层 Touch ID 认证，可使用免费 ad-hoc 签名，无需付费证书、provisioning profile 或 `.app` 包。Linux 使用 KDE KWallet 和可选的 polkit 授权，不修改 PAM/SDDM。

当前工作区的 macOS 交付文件包含登录、旧格式密码库和网络代理修复，已通过 55 项应用自动化测试、严格 Clippy、签名后端到端测试及真实 API TLS 探测。已解锁真实账号完成了 16 项功能验证，包括读写同步、三类密钥的 SSH 登录、Git 签名和授权缓存。记录位于交付目录的 `validation.json` 与 `live-vault-validation.json`。

Linux x86_64 交付文件包含会话监控自动重连与普通用户 polkit 调用修复，已验证桌面延迟启动、屏保服务重启和授权拒绝路径。Linux 构建与回归测试记录位于交付目录的 `linux-build-validation.json` 与日志中。现有 Linux GNU 产物要求 glibc 2.39 或更高；较旧系统应在其目标环境构建。

Touch ID 成功路径、物理锁屏/睡眠及完整 Linux 桌面会话仍需要交互验收。暂不支持组织库管理、附件操作、主密码 reprompt 条目、SSO/FIDO2/API key 登录、邮件两步登录及 agent forwarding 授权。新设备邮件验证码与邮件两步登录不同，前者已支持。

## 从源码构建

需要 Rust stable、C/C++ 编译工具和 OpenSSH。保持已配置的 sccache wrapper 启用：

```sh
cargo build --release --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

macOS 签名应针对独立交付副本，避免后续 Cargo 构建覆盖签名：

```sh
mkdir -p artifacts/macos-arm64
install -m 0755 target/release/bw-agent artifacts/macos-arm64/bw-agent
codesign --force --sign - --identifier world.fansionia.bw-agent artifacts/macos-arm64/bw-agent
codesign --verify --strict artifacts/macos-arm64/bw-agent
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
