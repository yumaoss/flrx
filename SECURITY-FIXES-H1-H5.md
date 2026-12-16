# H1–H5 安全修复说明（基于 v4.0.0）

## H1 订阅独立凭据与撤销
- 多用户协议（VLESS/VMess/Trojan/Hysteria2/TUIC/AnyTLS/Naive/Mieru/Socks/HTTP、Shadowsocks-2022）改为每订阅独立凭据：订阅下发其自身的 uuid/password，内核 client 列表只含当前有效订阅（启用、未过期、未超流量、未被 IP 封禁）+ 管理员直连凭据 + 全局订阅凭据（配置了全局 token 时）。入站 settings 里的共享凭据不再作为 client 下发，旧配置在同步后失效。
- Shadowsocks-2022 使用 `serverPSK:userPSK` 多用户形式，userPSK 由订阅密码派生（`flyx-ss2022-user-v1`），无需额外存储。
- 单凭据协议（Snell、旧版 Shadowsocks 方法、WireGuard）无法在同一端口承载多用户：订阅停用（禁用/过期/超额/IP 封禁）时自动轮换 Snell/旧版 SS 入站共享密码并同步，旧配置随之失效；其余订阅下次拉取获得新密码。WireGuard 仍为单 peer，未纳入轮换。
- 订阅重置同时轮换 token + uuid + password。订阅新建/修改/删除/批量操作后立即同步所有内核；后台每 60 秒对账过期/超额/IP 封禁 transitions（`subscription.applied_active` 状态机）。
- 管理员"直连分享"改用专用 admin client 凭据（存 vite_config `admin_client_uuid/password`）；全局订阅改用专用 global client 凭据。两者都不再暴露入站共享凭据。
- 迁移注意：升级后首次同步（节点上线或 60 秒对账）即移除共享凭据，**所有订阅用户必须重新拉取订阅**；管理员直连链接需重新复制。Socks/HTTP 入站现在始终要求账号密码（账号为 `sub-<订阅id>`/`admin`），不再有 noauth 开放代理。

## H2 节点遥测归属校验
- `ingest_kernel_status`：users/user_ips 上报先按订阅选择器语义校验该订阅是否由上报节点服务，未通过直接忽略；拒绝负数 bytes、非法 dir/proto；user_ips 必须为合法 IP 并规范化去重；counters 读写 prev 前校验入站归属。
- 残余面：`source_all` 订阅按定义可由任一节点上报；订阅 options 的 region/protocol 过滤未纳入归属判定。

## H3 配额封禁竞态与重试
- block/clear 与全量 nft sync 共用 per-node 锁串行化，旧快照冲掉封禁的竞态消除。
- enforce 改对账式：覆盖已 `status=0` 的应封禁 forward；失败记 `nft_rule_binding.status='block_pending'`，下一轮 enforce 自动补发，成功记 `blocked`。
- 残余面：重试依赖 enforce 触发（计数 ingest/配额检查）或节点上线 sync。

## H4 nft 同步失败 fail-closed
- 带防护需求（白名单/限速/端口跳跃）的内核，nft 同步失败时不启动进程并向面板报错；apply/control/恢复/supervise 重启路径统一先同步后启动。无防护需求的内核可降级运行（仅计数可能缺失，日志明示）。
- meta.json 缺失/损坏时拒绝 control start/restart 与 supervise 重启，重新 apply 可恢复。

## H5 白名单/网络强校验
- Agent 与面板双侧校验：`allow=Some(空)`、任一条目无法解析、`0.0.0.0/0`/`::/0` 等 /0 前缀、`network` 非 tcp/udp 子集、hop 只填一端或范围反写、负限速，全部整单拒绝而非静默降级。
- 升级注意：白名单里写错的 CIDR、填了 `0.0.0.0/0`、hop 范围写反的入站，升级后将明确报错且不启动——先修正配置。缺 nftables/权限的环境里，带白名单/限速/hop 的内核将不运行（此前无防护运行）。

## 验证
- `cargo test --workspace`：74 passed，1 ignored（flyx-common 14、flyx-panel 单元 16、panel 集成 16、flyx-agent 28）。
- 新增测试覆盖：每订阅 client 渲染、SS2022 派生 PSK、订阅有效性判定、遥测选择器归属与 IP 校验、白名单/network/hop 拒绝路径、nft 校验失败不触表。
