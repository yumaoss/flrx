# Changelog

## v4.1.0 (2026-12-18)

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
