# Changelog

## v4.3.13-rc30 (2026-12-27)

- 同步 `v4.3.13`：修复 `flyx_fw` 防火墙转发链 MSS 反向放大导致多跳中转断流（改为仅向下钳制 `maxseg size > N`），并新增 Cloudflare Zero Trust `/login` 自动整页续签跳转（带 15s 防循环保护）

## v4.3.12-rc29 (2026-12-27)

- 同步 `v4.3.12`：在服务器新建/编辑弹窗新增「**允许内网转发与探测**」一键开关，在线节点保存立即热生效并持久化写入 `/etc/flyx-agent/config.json`（离线节点重连自动同步，一键安装脚本自动写入），代理内核主动出站内网仍默认拦截（完整保留 `v4.1.0-rc` 拓扑链路能力）

## v4.3.11-rc28 (2026-12-27)

- 同步 `v4.3.11`：精简 `flrx-linux-arm64.tar.gz` 为 Agent 专用轻量静态包（~4 MB，适用甲骨文云 Ubuntu / Debian ARM64 节点），x86 面板一键安装脚本支持 ARM64 自动回退 GitHub Release 下载并完成 SHA-256 校验（完整保留 `v4.1.0-rc` 拓扑链路能力）

## v4.3.10-rc27 (2026-12-26)

- 同步 `v4.3.10`：新增 Linux ARM64（甲骨文云 Oracle Cloud Ampere A1 适配）全静态链接二进制发布包 `flrx-linux-arm64.tar.gz`（`aarch64-unknown-linux-musl`），并补齐面板在线自升级与面板缓存下载通道的 `amd64`/`arm64` 多架构支持（完整保留 `v4.1.0-rc` 拓扑链路能力）

## v4.3.9-rc26 (2026-12-26)

- 同步 `v4.3.9` 全部改进（保留 `v4.1.0-rc` 拓扑与全量链路能力）：
  - TLS 自签证书自动签发与指纹固定（`certMode = "self"`，纯 Rust X.509 v3 ECDSA P-256 + PKCS#8，自动写入 `certFingerprint`，Xray/sing-box 下发 PEM 文件，API 掩码私钥）
  - Xray 纯链式中转 DNS 隔离、sing-box 客户端 Shadowsocks `chacha20-ietf-poly1305` 规范化、`totp_disable` 轮换 `token_version`、Cookie CSRF `Referer` 回退校验、服务监控 `http`/`https` 保留完整 URL 与面板本机真实 HTTP 探测
  - 面板 `process_system_info` / `open_subscription` 下沉 `spawn_blocking`、消除 `tunnel_list` 5N+1 查询与 `failover` 锁泄漏；Agent 计数器 60s 落盘节流、`StatsSettlement` 裁剪、`ReplayPersister` 启动预热与异步落盘

## v4.3.8-rc25 (2026-12-26)

- 同步正式线 v4.3.8：优化 sing-box（1.14+ `certificate_providers`、DNS、`udp_fragment`、路由 `sniff`/`resolve`/`outbound_ip_strategy` 顺序、AnyTLS/链式出站兼容）及 Xray/Mieru/客户端订阅参数；修复状态页主题预览沙箱逃逸 XSS、安装脚本与自升级防降级/符号链接提权、CBOR 整数溢出；修复 `cleanup_conntrack` 误杀连接、防火墙重定向 `fib daddr type local`、防火墙独立控制通道、SQLite `with_init` 与跨 `.await` 连接持有等核心 Bug

- v4.3.7-rc24 同步 v4.3.7：加固 `flyx-agent` 私网出站守卫（`egress_guard` 放行内网入站回包且解耦 `allow_private_targets` 与 `allow_kernel_private_egress`，防落地扫描内网入口机）；修复返回界面偶发 `Request failed with status code 502`（纯只读接口瞬时网关错误自动退避重试、标签页唤醒防惊群缓冲与已缓存页静默刷新）


## v4.3.6-rc23 (2026-12-26)

- 同步正式线 v4.3.6：外部入口隧道添加中转/转发支持手动指定「下一跳端口（`nextHopPort`）」，直接复用外部入口已配好的目标端口；支持「外部入口 → 入站所在节点」两跳结构一键开启「外部入口直连入站端口（`directInbound`）」，不下发 nft 转发不抢占入站端口，同时完整保留订阅与拓扑链路

## v4.3.5-rc22 (2026-12-26)

- 同步正式线 v4.3.5：修复外部入口绑定/删除入站中转时误报「节点离线，中继转发规则未下发」；修复中转「检测」在外部入口上误报「探测服务器离线」（支持下一跳反测或跳过静默首跳）；中转弹窗与线路列表新增「外部入口请转发至：`下一跳IP:端口`」一键复制提示；拓扑功能保留

## v4.3.4-rc21 (2026-12-26)

- 同步正式线 v4.3.4：修复外部入口（无 Agent）在概览页「需要处理」、服务器在线率卡片、服务器网格卡片、服务器分组标题以及主机监控页被误判为「离线」的问题；概览清晰标注蓝色 `外部入口` 状态；拓扑功能保留

## v4.3.3-rc20 (2026-12-26)

- 同步正式线 v4.3.3：新增「外部入口（无 Agent）」完整模式（支持多跳隧道入口选择、可选反测端口、屏蔽 Agent 专属操作与离线告警、订阅自动使用外部入口 IP:端口）
- 修复拓扑链路 3 项问题：下游跳不再硬编码探测 TCP 443（依次取活跃转发端口 / 活跃 TCP 入站端口，否则静态待配转发）；转发末端优先通过 `node_inbound_relay` 或节点地址匹配关联面板内节点（不再重复生成同名外部伪节点，本机回环中转自动去自环）；纯 UDP 入站（Hysteria2/TUIC/WireGuard）改为平静 `UDP` 状态不再误跑 `TcpPing` 报红
- Linkscope 拓扑原生渲染外部入口（`ingress` 无探针节点，不计入探针离线数；配置反测端口时由下一跳自动反测延迟并计入分段总延迟，未配反测端口时显示静态外部转发链路）

## v4.3.2-rc19 (2026-12-26)

- 同步正式线 v4.3.2：严格隔离 RC 预发布与正式版升级通道（安装 RC 后默认自动跟踪 RC 通道检查更新与升级 Agent，不再误推荐正式版；新增「正式版 / RC 预发布」手动切换器；修复 `rc18 > rc9` 自然版本号比较）；拓扑功能保留

## v4.3.1-rc18 (2026-12-26)

- 同步正式线 v4.3.1：优化宿主机防火墙弹窗界面、字体层级与控件对齐（补全功能与限流开关文字标签、改为清晰开关卡片、修复限流单行对齐与边框样式）；拓扑功能保留

## v4.3.0-rc17 (2026-12-26)

- 同步正式线 v4.3.0：新增宿主机 nftables 防火墙管理（`table inet flyx_fw`、自定义端口/来源/面板节点白名单/限流、本机端口转发、自动联动入站/转发/ACME 80、Docker 动态检测与标准/严格模式、SSH 锁死拦截与 60 秒失联自动回滚、UFW/firewalld 安全接管）；拓扑功能保留

## v4.2.7-rc16 (2026-12-26)

- 同步正式线 v4.2.7：修复 SS2022 入站加密方式下拉菜单显示 `2022-blake3-aes-256-gcm` 但实际下发 `2022-blake3-aes-128-gcm` 的 bug；优化 Mihomo/Clash 节点参数（仅 TLS 节点输出 `skip-cert-verify`，SS 未开 UoT 不输出 `udp-over-tcp-version`）；新建服务器默认可用端口调整为 `1-65535`（自动分配优先 10000-65535）；`flyx-agent` 按需延迟创建 `table inet flyx` / `flyx_quota`；拓扑功能保留

## v4.2.1-rc10 (2026-12-23)

- 同步正式线 v4.2.1：存量入站预检、协议完整性复查 P1+P2 清零、导入警告接线、decryption-only 全格式跳过；拓扑功能保留

## v4.2.0-rc9 (2026-12-22)

- 同步 main v4.2.0 协议完整性

## v4.2.0-rc8 (2026-12-22)

- 同步 main v4.1.17 迁移修复

## v4.2.0-rc7 (2026-12-22)

- 同步 main v4.1.16 一键安装单元对齐

## v4.2.0-rc6 (2026-12-21)

- 同步 main v4.1.15 mita 目录修复覆盖

## v4.2.0-rc5 (2026-12-20)

- 同步 main v4.1.14 acme chown 修复

## v4.2.0-rc4 (2026-12-20)

- 同步 main v4.1.13 agent 特权面收敛

## v4.2.0-rc3 (2026-12-19)

- 同步 main v4.1.10–v4.1.12：升级硬刷新、旧前端自愈、agent 升级进度终态

## v4.2.0-rc2 (2026-12-19)

- 同步 main 设置页升级能力单一数据源修复；修复 ACME 证书未签发误报（检测三态、acme 目录 agent 可读、宽限期首次见到起算）

## v4.2.0-rc (2026-12-19)

- rc 分支合并 main v4.1.7 + 安全修复（TOTP fail-closed、确认限流、日志脱敏、恢复码熵）并保留拓扑功能（linkscope 前端、拓扑采样、link_anomaly 通知、隧道分段质量）；慢接口聚合、probe null、自升级等 main 修复一并保留


- VLESS/SS2022 P1 修复：后端组合校验（保存显式报错）、不支持即跳过、SS2022 分享链接 SIP022、SS 链式凭据按开关选、ShadowTLS 不宣称 UDP、plugin 归一、自签下发 insecure、flow 统一门控；Xray 配置统一现行 schema（users[]/扁平出站），节点 Xray 需 ≥ v26.5.9，旧核心会静默忽略未知字段

- AnyTLS 参数补齐：服务端 `padding_scheme` 可在入站表单配置（逐行校验格式），未配置下发面板默认方案（非 sing-anytls 全网默认，`stop=0` 关闭）；客户端 idle-session（检查间隔/超时/最少空闲会话，默认 30s/60s/1）可配置并下发到 mihomo、sing-box（时长字符串）、分享链接与链式出站，导入的 anytls 链接/Clash/sing-box 节点保留该参数

- 迁移事前审计三处修复：安装脚本递归 chown 排除 sing-box `acme` 证书库（内核属主、私钥 0600），agent 启动递归自愈 acme 子树属主/权限；tune 持久化改为原地截断写（unit 只放行单个 tune 文件，原子 rename/删除在 ProtectSystem=strict 下必失败），restore 清空不删文件；安装脚本检测 `flyx-agent.service.d/*.conf` drop-in 并在改动前中止，启动验证增加 AmbientCapabilities 实测

- 面板一键安装脚本与 `install-agent.sh` 对齐：嵌入同一 canonical agent unit（非 root `flyx-agent` 用户、AmbientCapabilities、完整 CapabilityBoundingSet 含 CAP_CHOWN、sysctl tune 文件与完整沙箱）；存量 root 形态节点重跑安装脚本安全迁移（备份、停服迁移属主、保留同节点 config、启动验证、失败自动回滚），面板内 agent 升级不强制改单元

- 面板内在线升级：设置页检查更新后点升级按钮升级面板自身——确认已发布 Release、官方包 checksums SHA-256 校验、安全解包与 `--version` 冒烟后由 root systemd path-unit helper 应用（固定路径白名单、备份、健康检查失败自动回滚）；降级需二次确认；旧版本首次启用需以 root 重跑一次 `install-panel.sh` 安装触发单元

- TOTP 两步验证：个人资料页扫码添加（二维码本地生成）、一次性恢复码、密码登录叠加验证码（通行证/GitHub 不叠加）、管理员可重置他人两步验证；secret 主密钥加密存储，加密备份含、明文备份掩码

## v4.1.7 (2026-12-19)

- 面板内自升级：设置页一键升级，官方包校验、备份、root helper 原子安装、健康检查失败自动回滚；首次启用需重跑一次 install-panel.sh 装 path unit

## v4.1.6 (2026-12-19)

- 修复新建入站后页面崩溃（probe 为 null 读 .ok），后端返回 skipped 占位、前端统一空值防护

## v4.1.5 (2026-12-19)

- 内核目录权限异常自动修复：chown 失败时经 root helper 修复属主/模式后重试启动，helper 不可用时报错附 root 修复命令

## v4.1.4 (2026-12-19)

- agent 升级自动持久化：沙箱下暂存新版经 root transient unit 校验哈希后原子安装并重启，不再需手动 install，失败自动回滚

## v4.1.3 (2026-12-18)

- 修复非 root agent 内核目录 chown 失败（属主已正确跳过）；面板慢接口聚合查询/索引、前端请求取消与轮询节流，解决页面切换 30s 超时

## v4.1.2 (2026-12-18)

- TOTP 两步验证：个人资料页扫码添加、恢复码、密码登录需验证码、管理员可重置他人 2FA

## v4.1.1 (2026-12-18)

- 修复 v4.1.0 审查发现：前端版本号、tunnel_failover 每节点通知开关、禁止密码登录开关显隐、README master.key 披露；OAuth 回调 XFH 只信 trusted proxy、JWKS 陈旧缓存上限、安装令牌先验后消费等 Low 项

## v4.1.0 (2026-12-18)

- 通知事件补齐（服务器掉线/恢复、节点连不上、延迟丢包异常、入口故障切换、回程线路变化、内核出错、服务器到期、订阅流量/到期、Gist 备份失败、每日汇总），全局开关 + 每节点开关，Telegram / Webhook 双通道
- 节点 agent 在线升级/回滚（官方包校验、smoke、watchdog 自动回滚、批量升级）；入口 DNS failover（Cloudflare 记录切换、阈值与冷却防抖）
- 订阅模板与图标库（Clash/Surge/sing-box 模板、Qure 与自定义图标库）、订阅流水线（地区分组、信息节点、国旗、排序、规则注入、链式落地/中转）
- GitHub OAuth + Passkey 登录（绑定后可禁用管理员密码登录）；Gist 加密备份与自动上传；状态页主题（内置主题 + 主题包安装、sandbox CSP）
- 安全审查 Critical→Low 修复：订阅计费接通内核 stats API（Xray 可计量，sing-box 官方构建不计量并诚实标注）、内核出口 SSRF 守卫、订阅/隧道吊销边界、agent 权限与下载 allowlist、备份导入真预览（两步确认）、config 密钥 master-key 加密、登录锁定与限流
- 面板下载通道：面板缓存 agent 发布包与内核/geodata，开启通道的节点（封 443 的国内机器）升级/安装/内核下载全经面板直连拉取，签名令牌绑定节点+哈希；删除 GitHub 代理中转
- 移除拓扑监控功能（linkscope 嵌入前端、/topology 页面、拓扑 API 与 10s 分段采样、拓扑链路异常通知）；admin 登录落地改回概览页。延迟测试点、节点延迟历史、地区检测国旗保留；隧道质量入口→出口改由质量探测轮次实测各跳聚合，中转延迟改手动探测实测。旧数据库的 link_measurement 表保留兼容，不再读写

- 登录入口固定为 `/login`（未登录访问受保护页/根路径跳转 `/login`，退出回 `/login`）；新增 Cloudflare Zero Trust Access 登录保护：设置填团队域名 + AUD Tag 启用后，登录 API 必须带有效 Access JWT（`Cf-Access-Jwt-Assertion` 头或 `CF_Authorization` cookie，面板本地 RS256 验签），直连 IP 登录被拒，应急恢复 `FLYX_DISABLE_CF_ACCESS=1`

## v4.1.0-rc3 (2026-12-18, prerelease)

- /login 登录入口 + Cloudflare Zero Trust Access 保护（面板侧校验 CF JWT，直连 IP 登录拒绝，应急 FLYX_DISABLE_CF_ACCESS=1）

## v4.1.0-rc2 (2026-12-18, prerelease)

- 面板下载通道：面板缓存 agent 发布包与内核/geodata 文件，开启通道的节点（封 443 的国内机器）升级/安装/内核下载全经面板直连拉取，签名令牌绑定节点+哈希
- 删除 GitHub 代理中转功能
- 地区检测去掉明文 HTTP 回退

## v4.1.0-rc (2026-12-17, prerelease)

- 拓扑监控（嵌入 linkscope 原版前端 + 后端适配）、通知事件补齐、节点升级、入口 DNS failover、订阅模板/图标库、Gist 备份、GitHub OAuth + Passkey 登录、状态页主题
- 安全审查 Critical+High 修复：订阅计费接通（stats API）、内核出口 SSRF 守卫、吊销边界、agent caps 清理与下载 allowlist、备份导入真预览
- Medium/Low 清扫：无入站 snell/mieru 停止而非崩溃循环、协议/security 大小写归一化、在线 IP 诚实标注、错误提示脱敏
- 下载通道改造：删除面板 GitHub 代理中转（`github_proxy_enabled` / `github_proxy_url` 设置与预设）；节点默认直连 GitHub，开启 `download_via_panel`（下载走面板通道）的节点 agent 包、内核与 geodata 均经面板缓存直供（面板先从 GitHub 下载、校验后缓存），适用于封 443 的国内机器，需填面板直连地址

## v4.0.1 (2026-12-16)

- 备份 UI：导出可选密码加密，导入加密备份输密码解密，敏感项跳过清单弹窗确认后导入
- Geodata 支持下发：GeoFile 协议增加 sha256，agent 按 pin 哈希校验下载并在每次启动复验
- 安装脚本：本地无构建产物时自动下载 GitHub Release 发布包并校验 SHA-256

## v4.0.0 (2026-12-16)

基于 kure29/flyx 使用 Rust 完整重构的首个公开版本。

### 安全修复（相对早期内部版本）
- 按订阅可撤销的入站凭据：禁用/过期/超量订阅的客户端从内核配置中移除，单凭据协议自动轮换密码
- 遥测归属校验、计数防伪造与速率上限、配额封锁竞态修复
- nft 白名单/限速/端口跳跃 fail-closed：配置非法或 nft 同步失败时拒绝启动内核
- 备份导出支持 PBKDF2 + AES-256-GCM 密码加密，敏感字段导入需显式确认
- 私网转发目标双重策略（面板意图 + agent 本地开关），元数据/环回等地址始终拒绝
- 内核下载 SHA-256 pin：latest 自动解析官方 release 并固定哈希，后续校验
- 内核进程权限降级（每内核独立 uid）、agent 最小权限 systemd 沙箱
- 登录渐进锁定、弱口令策略、节点密钥强度与 wss 校验

### 功能
- 多内核管理：Xray / sing-box / Snell / Mieru，17 种入站组合经 mihomo 实测连通
- VLESS Encryption（ML-KEM-768、random、0-RTT、Vision），密钥由节点 Xray 自动生成
- sing-box ACME 自动证书（agent 侧申请，HTTP-01 / Cloudflare / 阿里云 DNS-01）
- SS + ShadowTLS（sing-box detour）、入站 mihomo 节点预览（按 mihomo wiki 字段排序）
- 入站端口留空自动分配、编辑留空保留原端口
- Reality 默认 minClientVer 1.8.0，兼容 mihomo/sing-box 客户端
