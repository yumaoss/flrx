# FLYX-Rust (flrx)

> 本项目大量代码由 AI 辅助编写与审查，并在真实机器上做过多轮实机测试；但仍请在自己的环境先行验证、做好备份后再用于生产。当前版本 **v5.0.0**，仓库只保留 `main` 单线。

基于 [kure29/flyx](https://github.com/kure29/flyx) 使用 **Rust** 完整重构的流量转发与多内核代理节点管理面板。

## 核心架构变更

- **纯 Rust 后端与 Agent**：
  - `crates/flyx-common`：共享 API 响应信封、AES-256-GCM 加密、HmacSHA256 JWT（裸 Token，无 `Bearer` 前缀）、bcrypt/MD5 密码校验、`nftables` 规则渲染与 JSON 计数解析。
  - `crates/flyx-panel`：基于 `axum` + `tokio` + 内嵌 `SQLite`（`rusqlite` bundled WAL 模式）的面板服务，单端口同时提供 REST API、加密 WebSocket 枢纽、前端静态资源托管与 `/status/` 公开状态页。
  - `crates/flyx-agent`：原生 Linux Agent，通过加密 WebSocket 连接面板。
- **仅保留 Agent 内核态（`nftables`）转发模式**：
  - 移除 GOST 用户态隧道、realm、SSH-nftables、Docker 容器部署及跨面板联邦共享。
  - 转发规则由 Agent 本地调用内核态 `nft`（`table inet flyx` 执行 DNAT + masquerade + `forward` 双向字节计数；`table inet flyx_quota` 的 `blocked_ports` 实现不断计数即时暂停/恢复）。
  - 支持目标域名定期自动重解析、断点续载及主机 IP 转发自动开启。
- **零 Docker 原生部署**：
  - 使用 `systemd` 原生运行 `flyx-panel` 与 `flyx-agent`，内嵌 SQLite 零外部数据库依赖。
- **完整核心功能保留**：
  - 多用户与流量/规则配额管理
  - 多内核代理管理（`Xray`、`sing-box`、`Snell`、`Mieru` 四内核，内核版本有已验证最高线与坏版本门控）、入站协议（VLESS、VMess、Trojan、Shadowsocks/SS2022、Hysteria2、TUIC、AnyTLS、NaïveProxy、ShadowTLS、Snell、Mieru、WireGuard）、分享链接、外部节点导入、Agent 原生 443 TCP SNI 复用及 `flyx_kernel` 内核态限速/白名单/端口跳跃/流量统计
  - Sub-Store 风格订阅分发（Clash/Mihomo、sing-box、Surge、Base64）、节点组筛选/改名/排序、拉取 IP 审计
  - 延迟探测、回程路由探测、服务可用性监控、公开状态页、Telegram / Webhook 通知与 JSON 备份导入导出
  - 节点下载通道：节点默认直连 GitHub 下载 agent 包、内核与 geodata；开启「下载走面板通道」（`download_via_panel`）的节点改经面板拉取——面板先从 GitHub 下载、校验并缓存后直供，适用于封 443 的国内机器，需在系统设置填写「面板直连地址」
  - 登录入口固定为 `/login`（根路径未登录自动跳转），可与 Cloudflare Zero Trust Access 配合：面板经 cloudflared 域名访问时，在 Zero Trust → Access → Applications 新建 Self-hosted 应用（域名填面板域名、Path 填 `login`，策略选邮箱/IdP），访问登录页先过 Cloudflare 验证；再在系统设置「安全与登录 → Cloudflare Zero Trust」填团队域名与 AUD Tag 并启用，面板会对登录 API 本地校验 Cloudflare Access JWT（RS256 验签 + iss/aud/exp），绕过页面直打登录 API 或直连面板 IP:端口登录都会被拒绝。只护 `/login` 时订阅与 agent 通道不受影响。被锁在外面时设置环境变量 `FLYX_DISABLE_CF_ACCESS=1` 重启面板恢复
  - TOTP 两步验证：个人资料页扫码添加（二维码本地生成），密码登录叠加 6 位验证码或一次性恢复码；通行证/GitHub 登录不叠加。secret 主密钥加密存储，加密备份含、明文备份掩码，管理员可重置他人两步验证
  - 面板在线升级：设置页检查更新后点升级按钮即可升级面板自身（官方发布包 SHA-256 校验、root path-unit helper 应用、健康检查失败自动回滚）；旧版本首次启用需以 root 重跑一次 `install-panel.sh` 安装自升级触发单元

## 构建指南

### 1. 构建前端与状态页静态资产

```bash
cd vite-frontend
pnpm install
pnpm run build
pnpm run build:status-theme
```

### 2. 构建 Rust Workspace

```bash
cargo build --release --workspace
```

产出二进制：
- `target/release/flyx-panel`
- `target/release/flyx-agent`

### 3. 运行测试

```bash
cargo test --workspace
```

## 原生部署（systemd，无 Docker）

要求：Linux + systemd、root 权限；面板发布包为 amd64，agent 另有 arm64 包（仅 agent）。安装脚本会从 GitHub Release 下载发布包并强制校验 `checksums.txt` 的 SHA-256 与 Ed25519 签名（`checksums.txt.sig`，公钥指纹 `90604cf1...d07f05f1`），校验失败拒绝安装。

### 全新安装面板

```bash
curl -fsSL https://raw.githubusercontent.com/yumaoss/flrx/main/scripts/install-panel.sh -o install-panel.sh
bash install-panel.sh
```

- 默认安装最新正式版；指定版本用 `FLYX_VERSION`（自 v5.0.0 起只有 main 单线正式版，旧版本 Release 已删除、不再提供下载）：
  ```bash
  FLYX_VERSION=v5.0.0 bash install-panel.sh     # 指定版本
  ```
- 默认监听 `127.0.0.1:6365`，避免直接明文暴露公网；建议前置 Caddy/Nginx HTTPS 反向代理或 cloudflared 域名访问。确需直连时首次安装加 `PANEL_BIND=0.0.0.0`（端口可用 `SERVER_PORT` 改，默认 6365）：
  ```bash
  PANEL_BIND=0.0.0.0 bash install-panel.sh
  ```
- 首次启动自动生成随机管理员初始密码并写入 `/var/lib/flyx-panel/initial-admin-password`（或安装时以 `FLYX_INIT_ADMIN_PASSWORD` 指定，至少 12 位）；首次登录必须修改默认密码后方可使用管理接口。登录入口为 `/login`。
- 脚本同时安装面板自升级触发单元（`flyx-panel-upgrade.path`/`.service`）并启用，之后可在面板设置页在线升级。

#### 公网 HTTPS 反向代理示例（Caddy）

```caddyfile
panel.example.com {
    reverse_proxy 127.0.0.1:6365
}
```

### 安装节点 Agent

在面板「节点」页新建节点后，复制面板生成的安装命令到节点机以 root 执行即可（命令已带面板地址、节点密钥与版本）。要点：

- 海外节点默认直连 GitHub 下载 agent 包、内核与 geodata，agent 经面板域名 `wss://` 连接。
- 国内等无法直连 GitHub/443 的节点：先在系统设置填写「面板直连地址」，再在该节点开启「下载走面板通道」，**然后**再生成安装命令——脚本会改经面板缓存拉取 agent 包（面板先从 GitHub 下载、校验并缓存），后续内核/geodata 下载与 agent 升级同样走面板通道、不回退 GitHub。直连面板需明文 `ws://` 时命令会带 `allow_insecure_ws`（应用层 AES-256-GCM 加密仍在，明文仅为外壳；建议在面板机防火墙把直连端口只放行该节点 IP）。
- agent 以专用系统用户 `flyx-agent` 运行（非 root，仅保留 `CAP_NET_BIND_SERVICE` ambient 能力，`NoNewPrivileges=yes`，unit 配有完整沙箱）。nftables 防火墙/转发/内核表、conntrack 清理、`/proc/sys/net` 写入（ip_forward 与调优）、ping/traceroute 探测，以及按内核类型降权、内核信号、root 级持久化/修复等操作均由独立的 root daemon 服务 `flyx-agent-rootd.service`（`/usr/local/lib/flyx/flyx-agent-rootd`，root:root 0700，`NoNewPrivileges=yes` + 仅需能力集；启动绑定并 chown socket 后立即通过 capset 丢弃 `CAP_CHOWN`）通过 `/run/flyx-agent-rootd/helper.sock`（root:flyx-agent 0660）代理；daemon 校验对端 uid、固定操作码/参数（nft 脚本仅允许操作 FLYX 自有表，sysctl 仅允许受管键，探测仅接受 IP 字面量）、派生内核身份，并自行 fork/降权内核子进程与受信网络工具（stdout/stderr/退出事件/控制信号经 Unix socket fd 交给 agent，agent 断开时自动清理进程组）。agent 主进程不具备 `CAP_NET_ADMIN`/`CAP_NET_RAW` 及任何身份/所有权/DAC/kill 能力，不能直接修改宿主防火墙、路由、sysctl，不能 `setuid(0)` 或执行其它 setuid 程序。面板一键脚本与手动 `install-agent.sh` 安装同一 agent unit、root daemon unit 与二进制；安装验证通过后会删除遗留的旧 setuid helper 文件（程序不再包含 setuid helper 入口或兼容执行路径）。存量旧节点需重跑一键/手动安装脚本完成迁移并收敛权限模型，失败自动回滚到安装前形态。
- 手动安装亦可：`FLYX_SECRET=<节点密钥> bash scripts/install-agent.sh <面板地址> [ws|wss]`，远程明文 ws 需显式 `FLYX_ALLOW_INSECURE_WS=1`，脚本不会静默放行。

### 升级

升级前先备份数据库与主密钥（见下「备份与迁移」）。三条路径：

1. **面板内在线自升级（推荐）**：设置 → 系统与升级 → 检查更新 → 点「升级到 vX」。面板下载官方发布包、校验 SHA-256、备份后由 root helper 原子替换二进制与前端并重启，健康检查（`/login` 200 且运行二进制哈希一致）失败自动回滚。**首次启用注意**：从未装过自升级触发单元的旧版本，需先以 root 重跑一次 `install-panel.sh`（保留配置与数据）启用，之后即可全程面板内升级。
2. **脚本升级面板**：在面板机重跑安装脚本即覆盖升级，配置（`/etc/flyx-panel/env`）、数据库与管理员凭据保留：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/yumaoss/flrx/main/scripts/install-panel.sh -o install-panel.sh
   bash install-panel.sh                  # 升最新正式版
   FLYX_VERSION=v5.0.0 bash install-panel.sh  # 升/切到指定版本
   ```
3. **节点 agent 升级**：面板节点列表 → 操作菜单 → 升级，选择目标版本，agent 自行下载校验、原子安装到 `/usr/local/bin` 并重启确认，失败自动回滚，无需手动 `install`；开启面板通道的节点经面板缓存拉取。面板与 agent 建议同批升级到同一版本。**特权组件更新说明**：`persist-release` 会独立复核发布包签名、签名清单与包内 `flyx-agent` 哈希，并运行候选二进制 `--version` 解析实际版本（协议 ≥2 时还核对调用方声明的版本号；低于当前 root daemon 版本的降级必须存在 root 所有的 `/etc/flyx-agent/allow-downgrade` 标记），确认无误后在同一次持久化安装中分别原子刷新主二进制与 root daemon 副本 `/usr/local/lib/flyx/flyx-agent-rootd`；agent 启动及在线升级前会与 root daemon 做协议握手兼容检查（旧协议 daemon 自动进入兼容模式，协议高于 agent 支持版本时明确拒绝）；root daemon 服务声明 `PartOf=flyx-agent.service`，agent 重启时同步加载新 daemon。显式回退仅接受 root 所有的 `/usr/local/bin/flyx-agent.bak` 及 `.sha256` 侧车，以及配对的 `/usr/local/lib/flyx/flyx-agent-rootd.bak`，不会使用 Agent 可写数据目录中的暂存备份。root daemon 的 `persist` 操作码仅允许显式回退模式，任何普通安装/升级都必须经过带签名的 `persist-release` 验签路径。

**降级注意**：面板内升级选择旧版本需二次确认；面板与 Agent 均禁止未经节点本地 root 授权的降级：面板需在面板机创建 root 拥有的 `/etc/flyx-panel/allow-downgrade`，Agent 需在节点创建 root 拥有的 `/etc/flyx-agent/allow-downgrade`（均须为非符号链接普通文件、组/其他不可写，且父目录为 root 所有且组/其他不可写）。降级只能到支持 `--version` 冒烟校验的版本（自升级功能首版起），更旧版本会被拒绝，请改用脚本指定 `FLYX_VERSION` 降级。降级前务必备份数据库与 `master.key`，新版数据库结构未必与旧版兼容，必要时连同备份一起恢复。

**安全部署基线**：公网部署必须在 HTTPS 反向代理/Cloudflare 后使用（面板默认仅监听 `127.0.0.1`）；安装/升级节点需系统存在 `openssl`（用于发布清单签名校验）；`/etc/flyx-panel` 与 `/var/lib/flyx-panel` 仅面板用户可读，节点机 `/etc/flyx-agent` 为 root:flyx-agent 0750、`config.json` 为 root:flyx-agent 0640（仅 root 可写，agent 只读）；`/etc/sysctl.d/99-zz-flyx-tune.conf` 与旧镜像 `99-flyx-tune.conf` 为 root:root 0644（agent 只读），仅由 root daemon 的受管键校验 RPC 写入，agent unit 不再放行 `/etc/sysctl.d` 写入；`master.key` 与数据库必须一起离线备份。Agent 主进程仅保留 `CAP_NET_BIND_SERVICE` ambient 能力且 `NoNewPrivileges=yes`；网络管理与 root 级操作由独立沙箱化的 root daemon（`CAP_SETUID/CAP_SETGID/CAP_KILL/CAP_DAC_OVERRIDE/CAP_CHOWN/CAP_NET_BIND_SERVICE/CAP_NET_ADMIN/CAP_NET_RAW` + `NoNewPrivileges=yes`，`/proc/sys/net` 白名单可写）通过 0660 Unix socket 代理，daemon 校验对端 uid/固定操作码/参数（仅 FLYX 表 nft 脚本、受管 sysctl、IP 字面量探测）并自行降权内核子进程（每内核独立 UID/GID + NO_NEW_PRIVS）。请勿手工放宽 unit 权限、把 daemon 二进制设为非 root 可写或暴露 socket 给其它用户；迁移/更新权限模型后请重跑安装脚本。开机早期的 `flyx-fw-early.service` 也通过同一 root daemon 二进制的 early-apply 模式校验 `firewall-early.nft`（同样仅允许 FLYX 表脚本）后再执行 `nft -f -`，不会直接执行 Agent 可写目录中的任意 nft 脚本。内网转发/探测本地策略 `allow_private_targets` 只能由节点本地开启（安装/编辑 `config.json`、启动参数 `--allow-private-targets`，或创建 root 所有的 `/etc/flyx-agent/allow-private-targets`）；面板只能远程关闭，或在本地已授权时切换运行时开关，不能远程写入开启本地策略。root daemon 对私网目标的 ICMP/traceroute 探测也会独立复核节点本地授权（root 所有且组/其他不可写的 `/etc/flyx-agent/allow-private-targets` 标记，或同一安全属主/权限的节点本地 `/etc/flyx-agent/config.json` 中 `allow_private_targets=true`，且父目录 `/etc/flyx-agent` 须为 root 所有且组/其他不可写）；仅通过启动参数临时开启时请同时创建该 root 标记。存量节点若 config.json/标记仍为 agent 可写，须按安装脚本基线改为 root 所有后本地授权才会被认可。节点地区自动识别默认关闭；管理员在系统设置显式开启后，面板才会把节点公网 IP 发送给第三方 `ipapi.co` 查询国家代码，不涉及凭据/节点名/流量数据。Agent 会随内核遥测上报本机 TCP LISTEN/UDP 绑定端口，面板在普通用户转发端口校验和自动分配时一并避让，避免占用静态保留表之外的本机服务端口。公开订阅渲染响应带 DB 触发器维护的版本号缓存（节点/入站/模板/订阅等变更即失效，TTL 60 秒），并仍逐次执行访问与拉取日志校验。订阅遥测归属判定现在同时应用订阅/节点组的 region、protocol、include/exclude 过滤。nft 流量计数的规则代际绑定持久化在 `node.nft_generation`，面板重启后仍拒绝陈旧/重放的计数样本，仅接受当前已下发代际。订阅 token/uuid/password 以主密钥 AES-256-GCM 加密落库（token 采用确定性加密以保留唯一索引与公开订阅按 token 精确查找，uuid/password 随机 nonce；API/备份导出时解密，备份导入与重置时重新加密；首次启动自动加密存量明文行并幂等跳过已加密行，密钥来自 `FLYX_MASTER_KEY` 或数据目录 `master.key`，须与数据库一起离线备份）。登录、通行证/GitHub 与 TOTP 操作仅通过 `HttpOnly` 的 `flyx_session` Cookie 下发会话令牌，JSON 响应不再返回 `token` 字段；非浏览器 API 客户端可从登录响应 `Set-Cookie` 提取会话令牌后使用 `Authorization` 头或 Cookie。生产构建忽略 `FLYX_ALLOW_KERNEL_AS_AGENT`，内核无法降级到独立 UID/GID 时一律拒绝启动，不会回退为与 Agent 共享 uid 运行（该开关仅用于单元测试覆盖 AsAgent 路径）。

### 环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `SERVER_ADDR` | `127.0.0.1:6365` | 面板监听地址（公网暴露需显式设置或前置 HTTPS 反向代理） |
| `PANEL_BIND` | `127.0.0.1` | `install-panel.sh` 首次安装绑定的主机地址 |
| `FLYX_INIT_ADMIN_PASSWORD` | 随机生成 20 位 | 首次初始化管理员密码（至少 12 位） |
| `TRUSTED_PROXIES` | `127.0.0.1,::1` | 信任 `X-Forwarded-For` 的反向代理 IP（逗号分隔） |
| `CORS_ALLOWED_ORIGINS` | 空（仅同源） | 允许的跨域 Origin 列表（本地联调可设 `http://localhost:5173`） |
| `DB_PATH` | `./data/flyx.db` | SQLite 数据库路径 |
| `JWT_SECRET` | 自动生成并持久化 | JWT 签名密钥 |
| `FLYX_MASTER_KEY` | 数据目录 `master.key` 文件（0600，首次启动生成） | 凭据加密主密钥（64 位 hex / 32 字节 base64 / ≥32 字节口令）；设置后优先于 `master.key` 文件 |
| `FRONTEND_DIR` | `./vite-frontend/dist` | 前端静态资源目录 |
| `BUILTIN_STATUS_THEME_DIR` | `./vite-frontend/dist-status-theme` | 内置状态页主题目录 |
| `AGENT_BIN_DIR` | `./data/agent-bin` | 供节点一键脚本下载的 `flyx-agent` 二进制目录 |

#### 备份与迁移：`master.key` 必须与数据库一起备份

面板保存的凭据（Cloudflare / Turnstile / Telegram / Webhook / GitHub OAuth 等密钥）用主密钥加密后存入数据库。主密钥默认在数据库同目录的 `master.key` 文件（0600），不在数据库内。**备份、迁移、恢复数据库时，必须把 `master.key` 与数据库文件一起备份和还原**（或在新机器设置相同的 `FLYX_MASTER_KEY` 环境变量）；只恢复数据库而换了主密钥，已加密的凭据将无法解密，只能逐个重新填写。JSON 备份导出同理：加密导出包含解密后的凭据、明文导出会掩码，但恢复到另一台面板后仍需该面板的主密钥重新加密保存。

## v5.0.0 升级与回滚注意

- 升级前备份数据库与 `master.key`；先升级面板，再升级各节点 Agent。
- **存量节点必须逐台重跑一次安装脚本**（面板「安装」或 `scripts/install-agent.sh`）完成权限/unit 迁移：`/etc/flyx-agent` 与 `config.json` 改为 root 只读、`/etc/sysctl.d/99-zz-flyx-tune.conf` 与旧镜像改为 root:root 0644 且写入改由 root daemon 受管 RPC、`flyx-agent.service` / `flyx-agent-rootd.service` 更新 `ReadWritePaths`、创建 `flyx-agent`/`flyx-kernel` 系统用户并移除旧 helper。未重跑前调优持久化写入会明确失败并提示重跑安装脚本，旧 unit 权限也仍过宽。
- 本版起订阅 `token/uuid/password` 已用主密钥加密落库。**不要只回滚二进制**：恢复 v5.0.0 之前的旧二进制前必须同时恢复升级前的数据库与对应 `master.key` 备份；否则旧二进制会把 `enc2:` 密文当明文，所有订阅拉取/渲染都会失效。通过面板自助升级的降级仍受 `allow-downgrade` 本地标记门控。
- 仅支持 Linux + systemd（需 root 运行安装脚本）；无 systemd 环境不提供受支持的部署形态。
- 发布签名私钥治理、轮换与泄露应急流程见 `RELEASE-SIGNING.md`。

## 防火墙（nftables）

- 节点防火墙**默认关闭**，升级不会自动开启；需在面板逐台开启并确认（应用后有确认窗口，超时自动回滚）。开启后 input/forward 默认 drop，自动放行入站/转发/SSH（SSH 任意来源会给出风险警告，密钥登录可自动判定或手动确认，警告可逐条已知悉）。
- 云厂商安全组/外部入口仍需在云侧自管；ACME HTTP-01 的 80/tcp 在存在公网 ACME 入站时常开任意来源（见已知限制）。

## 全新空库重建（可选）

不想在旧数据上升级时，可重置面板服务器系统后全新安装 v5.0.0、空库重建、节点逐台重新接入：

1. 重装前仍先完整备份旧 DB + `master.key` + cloudflared 凭据 + 面板 env，并导出/记录节点、入站、隧道、用户、订阅、模板清单（订阅链接将全部失效需重新分发）。
2. 面板机先装：面板仅监听 `127.0.0.1:6365`，经 cloudflared/HTTPS 反代访问；Cloudflare 侧规则需豁免 `/api/v1/open_api/`（agent/订阅/内核分发）与 `/system-info`（agent WS 通道），公开状态页另需豁免 `/status/*` 与 `/api/v1/public/status*`。
3. 海外节点逐台在面板新建后跑一键安装命令接入；国内受限节点最后接入（先填面板直连地址、开启下载走面板通道再生成安装命令，直连端口防火墙只放行该节点 IP）。
4. 逐台确认 agent 在线、入站同步、防火墙按需开启、订阅可拉取后再切流量。

## 已知限制

- WireGuard 入站为单 peer 共享配置，不支持按订阅单独撤销；停用/到期/删除等撤销路径会像 Snell/共享 Shadowsocks 一样轮换服务端/客户端密钥（含已配置 PSK）并同步，使已分发的旧客户端配置失效（用户重新拉取订阅获得新密钥）。
- 单凭据共享入站（Snell、旧版 Shadowsocks 共享密码、ShadowTLS、WireGuard）在同一入站仍被其他有效订阅共享时，撤销路径会跳过凭据轮换以避免中断其他订阅，已停用/重置订阅的旧客户端可能继续可用直至共享解除或下次轮换；请避免多个订阅共用同一单凭据入站，或改用每订阅多用户协议。
- ACME HTTP-01 的 80/tcp 在存在公网 ACME 入站时需常开任意来源（续期时机由内核决定，无法仅按校验窗口临时放行）；面板给出风险警告并要求明确知悉，不需要 HTTP-01 的节点请改用 DNS-01。
- NaïveProxy 无法生成 mihomo 节点（mihomo 不支持该协议），预览会明确提示。
- ACME 自动证书仅 sing-box 内核支持，在 agent 所在机器上由 sing-box 申请（HTTP-01 需域名解析到该机器且 80 端口可达，或使用 Cloudflare/阿里云 DNS-01）。
- VLESS Encryption 客户端需 Xray 25.9+ / 新版 Mihomo / Surge 6+。
- 节点 Xray 内核需 ≥ v26.5.9（面板下发现行 `users[]`/扁平出站 schema，旧核心会静默忽略未知字段导致用户全丢）。
- 订阅流量计量走内核 stats API：Xray 入站可计量；sing-box 官方构建不含 `with_v2ray_api`，其协议（Hysteria2/TUIC/AnyTLS/Naïve 等）不计量（面板日志与前端文案会标注，带该 tag 的自定义构建可计量）。WireGuard/Snell/Mieru/共享密码 Shadowsocks/ShadowTLS 不计量，流量上限对这些协议不触发。
- 在线 IP 统计暂不支持（内核不提供 per-user 源 IP）：在线 IP 上限不会触发暂停/停用；24 小时订阅拉取 IP 限制与拉取记录可用。
- 用户级流量配额（`flow` / `flowMiB`）同时统计转发与已计量协议的订阅/内核流量；未计量协议（见下条）不计入，因此不触发配额。用户级到期/禁用会停止转发并撤销订阅内核访问。
- 节点级 `expiryTime` / `trafficQuotaGb` 仅用于服务器续费、成本与用量展示/提醒，不会自动停用节点或中断服务；如需按节点停服请由管理员禁用/删除相关入站、转发或节点。
- Snell 内核没有已验证的 `--version` 参数，内核列表的实测二进制版本会显示 `unknown`（不会误报为版本漂移）；默认 Snell 入站版本为 v5，与默认 5.0.1 内核匹配，若升级到 6.0.0 内核请在入站中选择 v6（不匹配会明确提示同步错误）。
- 删除/停用订阅或用户时，若存在离线节点，响应会带 `syncError` 提示旧凭据/旧配置在未同步节点上仍可用；这是真实状态提示，请在节点恢复在线后确认同步完成或重新下发。
- 备份导入为两步流程（预览 → 确认敏感项后落库）；SNI mux 路由与 fallback 仅允许 loopback 目标，面板同步时会把后端入站的中转白名单/额外白名单镜像为 mux 的源 IP allow 列表（含 fallbackAllow），并按后端入站 `acceptProxyProtocol` 设置 `proxyProtocol`；后端白名单或 proxy 标志变更会随内核同步重新下发 mux。
- 外部内核下载镜像需在 agent 本地配置 `download_hosts`（官方 GitHub 直连与面板通道不受影响）。
- 发布包完整性：面板/Agent/安装脚本除 SHA-256 外强制校验 `checksums.txt.sig`（离线 Ed25519 私钥签名，公钥内置于 `release-public-key.hex` 与脚本中）；未签名或验签失败的发布包一律拒绝安装/升级。发布时用 `scripts/sign-release.sh checksums.txt <离线私钥> <版本号>` 写入并签名 `# flyx-release-version:` 版本标记后上传；安装脚本与面板/Agent 升级会校验签名、版本标记与包内二进制 `--version` 一致，默认拒绝静默降级（需显式 `FLYX_ALLOW_DOWNGRADE=1` / root 本地降级标记）。
- 发布包含 amd64（面板+agent）与 arm64（仅 agent，面板仅 amd64）；arm64 未在真实 ARM 硬件上验证（仅 qemu 冒烟）；Passkey 需 HTTPS 域名且未在全部认证器上实测；Loon/QX 订阅字段按公开惯例生成，未在真实客户端逐一验证。

## 致谢

- [kure29/flyx](https://github.com/kure29/flyx)：本项目的上游原项目，面板功能与形态源于此，感谢原作者的开源工作。
- [Karal23/linkscope](https://github.com/Karal23/linkscope)（MIT）：历史 rc 线的拓扑功能前端曾源自该项目，感谢作者 Karal23 的开源拓扑可视化实现。自 v5.0.0 起仓库为 main 单线，不再提供拓扑功能。

## 许可证

本项目基于 [kure29/flyx](https://github.com/kure29/flyx)（GPL-3.0）重构，以 **GPL-3.0** 协议发布，见 [LICENSE](LICENSE)。
