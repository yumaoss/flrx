！！！！！！全程AI！！！！！！！
不能部署使用！！！！！！！！！！！！

# FLYX-Rust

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
  - 多内核代理管理（`Xray`、`sing-box`、`Snell`、`Mieru`）、入站、分享链接、外部节点导入、Agent 原生 443 TCP SNI 复用及 `flyx_kernel` 内核态限速/白名单/端口跳跃/流量统计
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

### 安装面板端

```bash
chmod +x scripts/install-panel.sh scripts/install-agent.sh
sudo ./scripts/install-panel.sh
```

安装脚本同时安装面板自升级触发单元（`flyx-panel-upgrade.path`/`.service`）并启用，之后可在面板设置页在线升级面板自身；从旧版本升级上来的机器首次需重跑一次本脚本启用该功能。

默认监听 `127.0.0.1:6365`（避免直接明文暴露公网），首次启动会自动生成随机管理员初始密码并写入 `/var/lib/flyx-panel/initial-admin-password`（或通过 `FLYX_INIT_ADMIN_PASSWORD` 指定），首次登录必须修改默认密码后方可使用管理接口。

#### 公网 HTTPS 反向代理示例（Caddy）

```caddyfile
panel.example.com {
    reverse_proxy 127.0.0.1:6365
}
```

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

## 已知限制

- WireGuard 入站为单 peer 共享配置，不支持按订阅单独撤销；禁用/过期订阅不会切断已分发的 WireGuard 客户端。
- NaïveProxy 无法生成 mihomo 节点（mihomo 不支持该协议），预览会明确提示。
- ACME 自动证书仅 sing-box 内核支持，在 agent 所在机器上由 sing-box 申请（HTTP-01 需域名解析到该机器且 80 端口可达，或使用 Cloudflare/阿里云 DNS-01）。
- VLESS Encryption 客户端需 Xray 25.9+ / 新版 Mihomo / Surge 6+。
- 订阅流量计量走内核 stats API：Xray 入站可计量；sing-box 官方构建不含 `with_v2ray_api`，其协议（Hysteria2/TUIC/AnyTLS/Naïve 等）不计量（面板日志与前端文案会标注，带该 tag 的自定义构建可计量）。WireGuard/Snell/Mieru/共享密码 Shadowsocks/ShadowTLS 不计量，流量上限对这些协议不触发。
- 在线 IP 统计暂不支持（内核不提供 per-user 源 IP）：在线 IP 上限不会触发暂停/停用；24 小时订阅拉取 IP 限制与拉取记录可用。
- 备份导入为两步流程（预览 → 确认敏感项后落库）；SNI mux fallback 仅允许 loopback 目标。
- 外部内核下载镜像需在 agent 本地配置 `download_hosts`（官方 GitHub 直连与面板通道不受影响）；checksums 未签名（面板在线升级同此口径：信任 GitHub 账号与 TLS）。
- 无 arm64 发布包；Passkey 需 HTTPS 域名且未在全部认证器上实测；Loon/QX 订阅字段按公开惯例生成，未在真实客户端逐一验证。

## 致谢

拓扑监控的国旗资产与异常判定思路来自 [Karal23/linkscope](https://github.com/Karal23/linkscope)（MIT）。

## 许可证

本项目基于 [kure29/flyx](https://github.com/kure29/flyx)（GPL-3.0）重构，以 **GPL-3.0** 协议发布，见 [LICENSE](LICENSE)。
