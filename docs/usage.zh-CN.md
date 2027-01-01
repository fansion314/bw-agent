# bw-agent 使用与配置手册

命令中的 `EMAIL`、`ITEM_ID`、`SSH_ITEM_ID`、`REQUEST_ID` 都是需要替换的占位符。条目 ID 来自 `item list` / `agent keys list`，审批 ID 来自 `approvals list`。

## 安装与命令路径

项目发布页位于 [GitHub `fansion314/bw-agent` 的正式版 v0.1.0](https://github.com/fansion314/bw-agent/releases/tag/v0.1.0)。也可使用下列软件包渠道安装。

### Arch Linux x86_64

按[软件包仓库说明](https://github.com/fansion314/packages#arch-linux--cachyos直接用-pacman)添加 `fansionia` 仓库及签名密钥，然后随系统完整升级安装。

```sh
sudo pacman -Syu fansionia/bw-agent
```

也可按[配方仓库说明](https://github.com/fansion314/packages#arch-linux--cachyos用-paru-配方)配置 paru，再选择源码配方 `bw-agent` 或预构建包配方 `bw-agent-bin`。

```sh
paru -S bw-agent
# 或 paru -S bw-agent-bin
```

### Apple Silicon Mac，macOS 15 或更高版本

首次安装时，任选下面一个来源添加 `fansionia/tap`。两者的安装命令相同。

```sh
brew tap fansionia/tap https://github.com/fansion314/packages.git
# 或 brew tap fansionia/tap https://cnb.cool/fansionia/packages
brew install fansionia/tap/bw-agent
```

下文使用 PATH 中的 `bw-agent`。安装后可用 `command -v bw-agent` 确认调用路径，再用 `bw-agent --version` 确认版本。从 GitHub 发行包或源码手动安装时，请把程序放在 `~/.local/bin` 等稳定位置并加入 PATH。

## 首次登录

```sh
bw-agent login you@example.com                         # US，默认
bw-agent login you@example.com --server eu             # EU
bw-agent login you@example.com --server https://vault.example.com
```

`login` 自动启动 daemon，终端隐藏输入主密码。需要验证时，会自动提示输入 TOTP 或新设备邮件验证码。也可以显式请求输入：

```sh
bw-agent login you@example.com --totp
bw-agent login you@example.com --email-code
```

两个参数都是开关，不在参数后附加验证码。`--email-code` 用于新设备邮件验证，不支持账号的“邮件两步登录”方式。非交互环境遇到验证要求会报错，不会无限等待；主密码可通过 `--password-stdin` 从标准输入读取。

```sh
bw-agent status
bw-agent sync
bw-agent item list
```

状态中 `vault.email` 非空表示已保存账号，`vault.unlocked` 表示当前是否解锁，`cached_items` 包含缓存的回收站条目。`requires_login: true` 表示服务端会话已失效，需要重新登录。

若登录返回 `logged_in: true` 和 `sync_error`，账号登录已完成。先排查同步错误，再执行 `bw-agent sync`，不要重复登录。

## 日常启动、解锁与退出

已登录后，重启 daemon 只需要再次解锁，不需要 TOTP：

```sh
bw-agent daemon start
bw-agent unlock
bw-agent sync
```

已登记系统钥匙串时，可用 `bw-agent unlock --system` 替代密码解锁。

| 操作 | 命令 | 结果 |
| --- | --- | --- |
| 查看状态 | `bw-agent status` | 查看登录、解锁、同步和 SSH socket 状态 |
| 手动锁库 | `bw-agent lock` | 撤销内存密钥、待处理审批及授权缓存，并持久暂停自动解锁 |
| 解锁 | `bw-agent unlock` | 输入主密码，恢复当前账号，无需重新登录 |
| 停止独立 daemon | `bw-agent daemon stop` | 停止后台进程，保留加密缓存及登录会话 |
| 退出账号 | `bw-agent logout` | 清除本地账号、缓存和 token；移除已登记解锁密钥及密钥启用选择 |

`logout` 不删除服务端密码库条目。手动 `lock` 后，即使配置了自动解锁并重启进程，也需要显式 `unlock` 才会解除暂停。

## 密码库查看与管理

```sh
bw-agent item list                         # 活跃条目
bw-agent item list github                  # 按名称搜索
bw-agent item list --deleted               # 包含回收站，查看 deleted 字段
bw-agent item get ITEM_ID                  # 默认隐藏秘密
bw-agent item get ITEM_ID --reveal         # 显式显示秘密
bw-agent item get ITEM_ID --field login.password
```

`--field` 会显式显示所选字段，也支持 `/login/password` 形式的 JSON Pointer。普通字符串默认直接输出；`--json` 强制 JSON 输出。

个人库常见条目类型可读取；创建和修改目前支持登录项、安全笔记、SSH 密钥。组织条目会从同步结果中排除，要求主密码 reprompt 的条目暂不支持读取秘密和修改。

创建登录项：

```json
{
  "type": 1,
  "name": "Example",
  "login": {
    "username": "alice",
    "password": "replace-this-value",
    "uris": [{"uri": "https://example.com", "match": 0}]
  }
}
```

将 JSON 放入受保护的文件后执行：

```sh
bw-agent item create --json-file create.json
bw-agent item edit ITEM_ID --json-file patch.json
bw-agent item delete ITEM_ID
bw-agent item restore ITEM_ID
```

`item delete` 是移入回收站，不是永久删除。编辑使用部分对象，例如 `{"login":{"password":"new-value"}}`；修改密码会保留密码历史。也可通过 stdin 传递 JSON，`--json-file -` 是默认值。含秘密的 JSON 文件应限制权限并在使用后移除。

安全笔记使用 `{"type":2,"name":"Example note","notes":"text","secureNote":{"type":0}}`。SSH 密钥优先使用下一节的专用命令。

本地 SQLite 保存服务端密文、加密 token 和必要元数据。已解锁时默认每 300 秒同步；离线可读取缓存并使用已启用的 SSH 密钥，远端增删改需要联网。编辑遇到版本冲突时先 `sync`，重新读取条目后再提交修改。

## SSH 密钥与终端接入

已有 Bitwarden SSH 条目时，直接列出并启用：

```sh
bw-agent agent keys list
bw-agent agent keys enable SSH_ITEM_ID
bw-agent agent keys disable SSH_ITEM_ID
```

只有显式启用、未删除且无需主密码 reprompt 的个人 SSH 条目会被加载。启用选择在 daemon 重启后保留；锁库时停止提供密钥。

生成或导入密钥：

```sh
bw-agent ssh-key generate --name laptop --algorithm ed25519
bw-agent ssh-key generate --name server --algorithm rsa
bw-agent ssh-key generate --name ecdsa --algorithm ecdsa-p256
bw-agent ssh-key import ~/.ssh/id_ed25519 --name imported
bw-agent ssh-key import ~/.ssh/encrypted_key --name imported --passphrase
```

支持 `ed25519`、`rsa`、`ecdsa`（等同 P256）、`ecdsa-p256`、`ecdsa-p384`、`ecdsa-p521`。`--passphrase` 会隐藏提示输入私钥口令。生成和导入成功后仍需单独 `agent keys enable`。

设置当前终端的 SSH agent：

```sh
# bash / zsh
eval "$(bw-agent agent env --shell zsh)"
```

```fish
# fish
bw-agent agent env --shell fish | source
```

`agent env` 只输出环境变量设置，不会启动 daemon 或解锁密码库。需要每个新终端都使用 bw-agent 时，将对应一行加入 shell 启动配置。

```sh
ssh-add -L
ssh user@host
```

目标服务器需要预先安装对应公钥。可以只导出公钥，避免将私钥写到本地：

```sh
mkdir -p ~/.ssh
bw-agent item get SSH_ITEM_ID --field sshKey.publicKey > ~/.ssh/bw-agent.pub
ssh -o IdentitiesOnly=yes -i ~/.ssh/bw-agent.pub user@host
```

GUI 或不继承终端环境的程序，可在 `~/.ssh/config` 中配置 `IdentityAgent`，值取自 `bw-agent agent env` 输出的 socket 绝对路径：

```sshconfig
Host example
    HostName server.example.com
    User alice
    IdentityAgent /absolute/path/to/agent.sock
    IdentityFile ~/.ssh/bw-agent.pub
    IdentitiesOnly yes
```

`ssh-add -L` 列出公钥；不使用 `ssh-add` 添加或删除密码库密钥。RSA 只提供 SHA-256/SHA-512 签名，不支持 SHA-1 RSA、硬件密钥、SSH 证书和 agent forwarding 授权。

## Git 提交签名

先启用 SSH 条目、设置 `SSH_AUTH_SOCK`，并按上一节导出公钥。然后在目标 Git 仓库中设置：

```sh
git config gpg.format ssh
git config user.signingkey "$HOME/.ssh/bw-agent.pub"
git config commit.gpgsign true
git commit -m "your message"
```

这些命令只配置当前 Git 仓库。Git 会通过 agent 使用对应私钥，签名仍受 bw-agent 授权模式约束。

本地验签还需要 allowed signers 文件，每行格式为 `邮箱 公钥类型 公钥内容`，其中邮箱应匹配提交者邮箱：

```text
you@example.com ssh-ed25519 AAAA...your-public-key...
```

```sh
git config gpg.ssh.allowedSignersFile "$HOME/.ssh/allowed_signers"
git verify-commit HEAD
```

## 解锁方式与签名授权

这两组配置相互独立：解锁密码库让密钥可用，签名授权决定某个客户端能否使用已启用的密钥。

### 密码库解锁

| 方式 | 设置 | 使用方式 |
| --- | --- | --- |
| 手动密码，默认 | 无需登记系统密码库 | `bw-agent unlock` |
| 系统认证 | 已解锁时执行 `bw-agent keyring enroll --mode system` | `bw-agent unlock --system` |
| 自动恢复 | 已解锁时执行 `bw-agent keyring enroll --mode auto` | daemon 启动或桌面恢复后，在系统密码库允许时自动恢复 |

登记保存的是解锁密钥，不是主密码。macOS 使用普通登录钥匙串，在 `system` 模式下先进行应用层 Touch ID 认证；钥匙串条目本身没有强制每次读取都验证指纹的访问控制。免费 ad-hoc 签名足够，无需付费开发者账号；升级二进制后系统可能要求重新允许钥匙串访问。本项目未提供 Apple 公证。

Linux 只使用 KDE KWallet。polkit 返回授权结果，不能代替用户提供 Bitwarden 主密码，所以系统解锁需要先登记密钥。polkit policy 的安装方式见后文。自动恢复依赖钱包已被现有 PAM/SDDM 流程解锁；程序不会修改 PAM，也不会在自动模式下主动解锁已锁定的钱包。

默认情况下，锁屏和睡眠都会锁库。没有空闲超时。

需要在锁屏期间通过远程终端使用 SSH 时，执行 `bw-agent config set lock_on_screen_lock false`。只要系统醒着、当前用户的桌面会话仍处于活动状态，普通锁屏就会保留已解锁的密码库和 SSH 密钥。即使 daemon 在锁屏时启动，也能用主密码执行 `bw-agent login <邮箱>` 或 `bw-agent unlock`。`status` 中的 `session_monitor: "locked"` 描述的是屏幕状态，密码库状态请看 `vault.unlocked`。锁屏期间改回 `true` 会立即锁库并撤销密钥。

睡眠、手动锁库、会话监视器断开和 macOS 切换用户仍会锁库。唤醒后确认会话状态，若屏幕仍锁定且上述选项为 `false`，可以重新输入主密码。自动解锁和 `unlock --system` 仍需已解锁的桌面。原有 SSH 签名审批规则继续生效。设置为 `false` 时，同一系统用户的进程在锁屏期间也能访问已解锁的密码库。

```sh
bw-agent keyring remove       # 删除已保存解锁密钥，恢复 manual 模式
```

仅执行 `config set unlock_mode manual` 不会删除已保存的系统密码库条目；需要移除密钥时用 `keyring remove`。

### SSH 签名授权

| `approval_mode` | 行为 |
| --- | --- |
| `cached`（默认） | 首次批准后，对同一密钥、客户端进程及用途缓存授权 |
| `always` | 每次签名都审批 |
| `automatic` | 密码库已解锁且密钥已启用时自动批准 |

`cached` 的默认有效期为 600 秒。缓存包含客户端 UID/PID、进程启动时间、可执行程序、签名用途等信息；新的 `ssh` 进程需要重新审批，不是“批准一次后所有终端都能用十分钟”。

`system_approval: true` 时可通过 macOS Touch ID / Linux polkit 授权。纯终端模式可这样设置：

```sh
bw-agent config set approval_mode cached
bw-agent config set system_approval false
bw-agent approvals watch
```

保持 `approvals watch` 在另一个终端运行，再执行 SSH 或 Git 签名。也可以逐条处理：

```sh
bw-agent approvals list
bw-agent approvals approve REQUEST_ID
bw-agent approvals deny REQUEST_ID
```

审批默认 60 秒超时，取消、断连和超时都拒绝签名。锁库、停用密钥及配置变更会撤销已有审批/缓存。`automatic` 会允许本机同一用户的进程对已启用密钥请求签名，因此只启用你愿意自动使用的密钥。

## 配置项速查

```sh
bw-agent config get
bw-agent config set approval_timeout_seconds 120
bw-agent config set sync_interval_seconds 300
```

使用 `config set` 修改会保存配置并更新正在运行的 daemon。同步周期在下一轮定时等待时采用新值；需要立即同步时执行 `sync`。

| 配置项 | 默认值 | 可选值 / 范围 | 说明 |
| --- | --- | --- | --- |
| `unlock_mode` | `manual` | `manual` / `system` / `auto` | system/auto 应先通过 `keyring enroll` 登记密钥 |
| `lock_on_screen_lock` | `true` | `true` / `false` | 锁屏时是否锁库并禁止主密码登录和解锁 |
| `approval_mode` | `cached` | `cached` / `always` / `automatic` | SSH 签名授权方式 |
| `system_approval` | `true` | `true` / `false` | 是否尝试系统认证；不控制密码库解锁模式 |
| `approval_ttl_seconds` | `600` | 0–86400 | cached 模式有效期；0 表示不保留有效缓存 |
| `approval_timeout_seconds` | `60` | 1–3600 | 一次签名审批的等待时间 |
| `sync_interval_seconds` | `300` | 至少 30 | 已解锁时的后台同步周期 |
| `enabled_keys` | `[]` | 条目 ID 集合 | 通过 `agent keys enable/disable` 管理 |
| `manual_lock` | `false` | 程序维护 | 通过 `lock` / `unlock` 管理 |
| `keyring_enrolled` | `false` | 程序维护 | 通过 `keyring enroll/remove` 管理 |

最后三项不能通过 `config set` 直接修改。程序优先使用内存中的配置，手动修改 `config.toml` 后需要重启 daemon。

常用组合：

```sh
# 终端输入密码，终端审批签名
bw-agent config set system_approval false
bw-agent config set approval_mode cached
# 另一个终端：bw-agent approvals watch

# 已解锁后登记系统认证，签名也尝试系统认证
bw-agent keyring enroll --mode system
bw-agent config set system_approval true
bw-agent config set approval_mode cached

# 按需选择自动恢复 + 自动签名
bw-agent keyring enroll --mode auto
bw-agent config set approval_mode automatic
```

## 后台服务与升级

独立 daemon：

```sh
bw-agent daemon start
bw-agent daemon status
bw-agent daemon stop
bw-agent daemon run          # 前台运行，供外部进程管理器托管
```

用户级服务：

```sh
bw-agent service install     # macOS launchd / Linux systemd --user
bw-agent service uninstall   # 停止并卸载用户服务；不退出账号
```

`bw-agent service install` 使用默认数据目录。初次安装会停掉现有的独立 daemon，等待其退出，再启动并确认由服务管理器接管的新进程。也可重复执行该命令来重载已有服务。登录会话、配置、加密缓存和密钥选择可继续使用，手动解锁模式需重新执行 `bw-agent unlock`。服务随用户会话启动。

Homebrew 安装的 LaunchAgent 使用当前 Homebrew 前缀下的 `opt/bw-agent/bin/bw-agent`。安装服务时会确认该链接指向当前执行文件。Homebrew 升级更新链接后，服务下次启动会使用新版本。若从旧版 Cellar 目录执行命令时校验失败，请检查 Homebrew 安装后用 `"$(brew --prefix)/opt/bw-agent/bin/bw-agent" service install` 重试。手动安装的服务使用执行文件的绝对路径，请先将程序固定在 `~/.local/bin` 等稳定目录。

通过当前安装渠道升级程序。

```sh
# pacman（完整系统升级）
sudo pacman -Syu
# paru（完整系统与配方升级）
paru -Syu
# Homebrew
brew upgrade fansionia/tap/bw-agent
```

升级后，有用户级服务时运行新版 `bw-agent service install`，随后按需解锁。这样也可将此前指向手动安装文件或旧 Cellar 路径的 LaunchAgent 切换到 Homebrew 的稳定路径。如果旧程序仍在 PATH 前面，macOS 可用 `"$(brew --prefix)/opt/bw-agent/bin/bw-agent" service install`，Arch 可用 `/usr/bin/bw-agent service install`。需要暂停用户级服务时，执行 `bw-agent service uninstall`。

继续使用独立 daemon 时，在程序升级后重启进程。

```sh
bw-agent daemon stop
bw-agent daemon start
bw-agent unlock
bw-agent sync
```

手动替换执行文件时，先停止独立 daemon，再替换文件并启动新版。已有有效登录会话时直接解锁即可。

## 代理、数据路径与诊断

macOS 自动读取系统 HTTP/HTTPS 代理，也支持 `HTTPS_PROXY`、`HTTP_PROXY`、`ALL_PROXY`、`NO_PROXY` 环境变量。Linux 使用环境代理。HTTP 代理地址示例：`http://127.0.0.1:7897`，包括用于 HTTPS CONNECT 时也使用这个 HTTP URL。当前未启用 SOCKS 支持。

代理设置在 daemon 启动时读取。终端 `export` 的变量不会传入已经运行的 daemon，托管服务也不会自动继承终端临时变量。回环地址的本地密码库直接连接。TLS 证书校验始终开启；连接失败最多三次尝试，已提交的写入不会因响应丢失而重放，HTTP 错误不会自动重试。

```sh
bw-agent doctor
bw-agent doctor --authenticate     # 显式发起一次系统认证
bw-agent doctor --test-keyring     # 使用随机诊断条目测试钥匙串读写与删除
```

普通 `doctor` 不读取保存的解锁密钥，也不触发指纹。输出包含实际 data/config/runtime 路径，runtime 内的 `daemon.log` 是后台日志，`agent.sock` 是 SSH socket。不要把 runtime、SQLite、系统钥匙串或服务配置当成构建缓存删除。

Linux 使用系统认证时，需要管理员安装 policy，并运行用户认证代理：

```sh
sudo install -m 0644 packaging/world.fansionia.bw-agent.policy /usr/share/polkit-1/actions/
```

`unlock --system`（登记为 `system` 时）与 SSH 的 `cached` / `always` 模式共用 polkit 认证。KDE 桌面应运行 polkit 用户认证代理；可用 `bw-agent doctor --authenticate` 显式测试是否弹出认证框。密码或指纹等可选方式由系统 polkit/PAM 配置决定，bw-agent 不自行配置指纹。`auto` 仅从已解锁的 KWallet 读取登记密钥，不触发这一步认证，因此不能用它是否成功判断 polkit 是否正常。

Linux 会话监控断开时会锁定密码库，并每两秒尝试重建监控。恢复监控后会重新检查睡眠和屏幕状态，按 `lock_on_screen_lock` 处理主密码解锁。`auto` 模式要求屏幕和钱包均已解锁，且没有手动锁定。登录初期桌面服务尚未就绪或服务重启后，无需重启 daemon 即可恢复。持续显示 `lost` 时，检查 runtime 目录内的 `daemon.log`、用户 D-Bus、桌面屏保服务与 logind；不要通过关闭锁屏检测绕过该状态。

独立测试实例可指定短路径：

```sh
bw-agent --data-dir /tmp/bwa-demo login you@example.com
bw-agent --data-dir /tmp/bwa-demo status
bw-agent --data-dir /tmp/bwa-demo agent env --shell zsh
```

同一实例的所有命令都要携带相同 `--data-dir`，也可设置 `BW_AGENT_DATA_DIR`。隔离目录内分别使用 `data/`、`config.toml`、`run/`；目录过长会触发 Unix socket 路径长度限制。

## 常见问题

| 现象 | 处理方式 |
| --- | --- |
| `already logged in` | 使用 `unlock` 和 `sync`；只有切换账号或会话撤销时才 logout/login |
| `logged_in: true` 同时有 `sync_error` | 登录已成功，修复网络或同步问题后单独 `sync` |
| daemon 重启后显示 `unlocked: false` | 手动模式下正常，执行 `unlock`；无需再次 TOTP |
| `version_header_missing` 或旧版 `invalid or unsupported cipher blob` | 更新程序并重启旧 daemon；已安装服务时重新 `service install` |
| `tls handshake eof` | 可先重试 `sync`；检查代理是否可用、daemon 是否读取最新代理设置。新版有有限重试，不关闭证书校验 |
| SSH 没有密钥 | 确认已解锁、条目未删除、已执行 `agent keys enable`，且当前程序使用正确的 `SSH_AUTH_SOCK` |
| SSH/Git 签名一直等待或被拒绝 | 查看 `approvals list`；使用系统认证或在另一终端运行 `approvals watch` |
| 自动模式在重启后不解锁 | 检查 `manual_lock`、钥匙串登记、桌面会话状态；手动 lock 后需显式 unlock |
| `requires_login: true` | 服务端会话失效，执行 logout 后重新 login；保存的解锁密钥不能恢复已撤销会话 |
| `item version conflict` | sync 后重新读取条目，再提交修改 |
