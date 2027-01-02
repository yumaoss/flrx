# Changelog

## v5.0.0 (2027-01-02)

- **全新大版本，main 单线**：自本版起仓库只保留 `main` 一条线（无 rc/拓扑线，拓扑功能不再提供）；旧分支与旧版 Release（二进制与说明）全部删除，历史版本不再提供下载与回退。升级前务必备份数据库与 `master.key` 并自行留存旧版安装包（如需回退）。
- **发布签名启用**：本版起所有发布包强制 Ed25519 签名验签（公钥指纹 `90604cf1...d07f05f1`，私钥由所有者离线独占持有）；未签名或验签失败一律拒绝安装/升级。签名治理见 `RELEASE-SIGNING.md`。
- **升级动作清单**：备份 DB + `master.key` → 先升面板 → 逐台节点重跑一次安装脚本（权限/unit 迁移，见 README「v5.0.0 升级与回滚注意」）→ 浏览器硬刷新一次；或按 README 全新空库重建、节点逐台重新接入。不要只回滚二进制（订阅凭据已加密落库，回滚须连同升级前 DB + `master.key` 一起恢复）。

- **安全加固与实机复查修复**：root daemon 增加受管调优配置落盘 RPC（`/etc/sysctl.d/99-zz-flyx-tune.conf` 与旧镜像 root:root 0644，agent unit 不再放行写入，daemon 仅接受受管键/类型校验后的内容）；调优 restore 接受内核 u32 上限及 tab 分隔值；Cookie `Secure`/HSTS 仅信任可信反代对端；发布清单签名绑定版本标记并支持多公钥钉选，安装脚本校验包内版本并默认拒绝静默降级；用户流量配额覆盖已计量订阅/内核流量并驱动订阅与转发双侧停用；WireGuard 撤销时轮换密钥/PSK；SNI mux 路由/fallback 自动镜像后端入站白名单并按 agent 版本门控 `fallbackAllow`（显式 allow 取交集、剔除回环）；conntrack 清理限定本机目的地址；计数每次上报变化持久化基线并在优雅停机时补抓尾部；订阅 token/uuid/password 主密钥加密落库；降级标记/本地私网授权要求 root 所有且组/其他不可写；节点到期/配额字段明示仅用于展示提醒；远程订阅源保存前拒绝私网字面地址、批量转发全部无权时返回 403、forward 更新先校验所有权再做 DNS/SSRF、conntrack 清理无法枚举本机地址时 fail-closed 且 RPC 必须带范围、待处理 tombstone 30 天 TTL 清理、安装面板备份改为 0600 root 并补齐 WAL/SHM（无 sqlite3 时）、root daemon 协议升至 3 显式拒绝版本偏斜、未登录/越权 API 与公开状态页返回真实 HTTP 状态码、前端错误响应保留后端业务 code；安装脚本与 Agent 的版本比较改为与 Rust 一致的 semver 预发布排序（正式版高于同核心 rc、rcN 按数值自然排序），已装二进制版本无法解析或不可执行时默认拒绝覆盖；面板安装备份拒绝 flyx.db-wal/-shm/-journal 符号链接、无 sqlite3 回退复制不跟随链接并保持备份 root 所有 0600；配额封禁在事务内重查当前用户/隧道状态，阻断下发后若已恢复则撤销陈旧阻断并还原本轮暂停，管理员重置不再被旧快照重新暂停；链式转发计数仅计入入口 hop；转发新增 `paused_reason` 区分配额暂停与手动暂停（存量暂停行默认按未知/手动安全值处理，不自动恢复），管理员流量重置仅恢复配额暂停的转发并清空原因，手动暂停保持暂停且不解封端口，重置路径缺失 `user_tunnel` 授权按撤销处理，管理员重置按全局口径不受残留禁用授权行影响，备份导出/导入保留暂停原因且导入状态限定 0/1；重置/单条恢复/批量恢复的端口解封前后按数据库当前状态复检，与并发手动暂停竞争时跳过或重封（重封后仍由同步收敛），重置后查询转发失败改为报错不再吞报成功；配额执行封禁后的撤销解封改为按转发实时状态走对账（手动暂停/已删除转发保持阻断，用户/转发状态缺失或查询错误按未知 fail-closed 不再误判为允许）；单条暂停在事务内原子读取当前端口并先同步暂停计划再确认阻断，消除并发改端口后的陈旧计划/旧端口快照窗口；离线单条/批量/重置恢复把解封请求持久化到 `forward_unblock_pending`，重连同步后补发解封并由周期任务重试，不再报成功后端口持续封死（节点/转发/隧道/用户删除及 NFT 状态遗忘同步清理）；待解封队列 drain 与单端口阻断 reconcile 前统一校验 `(forward_id, node_id, port)` 端口归属及用户/隧道配额与授权（不匹配/暂停/失权/超限丢弃并清理），改端口/换隧道/迁移/重建/暂停事务与备份导入统一清理过期 pending，agent `flyx_quota` 自愈改为精确比对 `elements` 清除多余残留元素；配额执行撤销及“封禁失败但当前已允许”分支统一走 `unblock_forward_port_or_queue`（含归属变更后的新活跃端口）；创建/更新/迁移/批量换隧道/入站中转等活跃转发路径（含手动指定与自动分配端口）统一走 `unblock_forward_port_or_queue`，避免复用配额封锁端口后新转发永久不通；NFT 运行时状态与防抖表迁入 `AppState`、drain/周期重试单飞化并补充 `pause_pending` 持久暂停重同步、备份导出/导入保留并裁剪 `forward_unblock_pending`、入队失败显式报错、`forget_node_nft_state` 仅在节点缺失或切换 external 时清理 pending（`clear_node_nftables` 在 Agent 确认表已清理后同样清理 pending），并消除 `quota_enforce_undo_does_not_unblock_manual_pause` 并行竞态；`ForwardPortBlockDesired` 区分 `Paused`（手动/配额暂停，清理 pending）与 `PolicyBlocked`（隧道禁用、用户/授权禁用/过期/超配额，保留 pending 不误解封），并在月度重置、用户更新提额/启用/续期、`batch_assign` 重授、`tunnel/update` 纯状态启用时统一恢复解封活跃转发；手动 `node/nftables/reconcile`、`forward/batch-redeploy`、`tunnel/batch-redeploy` 与 `external` 切回 `agent` 统一对节点/转发全部 desired-`Open` 端口执行 `unblock_forward_port_or_queue`（保持备份导入 H6 手动确认不自动下发）；补齐 `tunnel`/`node` 解封入队报错上报、`batch_toggle_forwards` savepoint 原子化、`pause_pending` 缺失 binding 补行与独立守卫+指数退避、drain 按节点异步锁序列化并清理非法行、reconcile 终局归属复检、enforce 多跳首轮全跳封禁、backup pending 裁剪 external 并仅计存活行数、`load_agent_forward_ports` 显式报错、agent `parse_quota_blocked_ports` 严格词界及服务名解析，以及 `staged_apply` 单测隔离宿主 rootd socket；配额策略翻转入口（月度重置、`user/update`、`tunnel/user/batch-assign`、`tunnel/update`）新增 `restore_quota_paused_forwards_in_tx`，在 `Immediate` 事务内复检策略后仅自动恢复 `status=0 AND paused_reason='quota'` 的转发并解封同步（绝不动 `manual` 或空原因存量暂停）；手动 `node/nftables/reconcile`、管理员 `forward/batch-redeploy` 与 `tunnel/batch-redeploy` 在离线或 sync 失败时仍执行 `unblock_forward_port_or_queue` / `unblock_open_ports_on_node` 入队待重连解封，同时保持错误/`failCount` 如实上报；修复 `forward/batch-redeploy` 与 `forward/batch-change-tunnel` 吞掉/提交后才调用 `load_agent_forward_ports` 的问题、`backup_import` 重复 `forwardUnblockPending` 键双计问题、`tunnel/batch-redeploy` 遗漏 `forward_port` 旧节点问题、`reconcile` 终局 `NotOwned+Open` 新归属未入队问题、`forget_node_nft_state` 清理 `pause_retry_backoff`/`draining_unblock_locks` 卫生问题，以及 agent `resolve_service_port` 调用 `getservbyname` 加锁保护且 tcp/udp 冲突时 fail-safe 返回 `None`；换隧道与手动恢复入口（`forward/update`、`forward/batch-change-tunnel`、`tunnel/delete` replace、`tunnel/batch-delete` replace、`forward/batch-redeploy`、`unblock_open_ports_on_node` 覆盖 `node/nftables/reconcile` 与 `tunnel/batch-redeploy`、`node/update` `external -> agent`）统一在事务内调用 `restore_quota_paused_forwards_in_tx` 恢复策略已允许的 `paused_reason='quota'` 转发并解封/入队同步（多跳同步覆盖兄弟 hop，绝不动 `manual` 或空原因存量暂停）；`unblock_open_forwards_for_user`、`unblock_open_ports_on_node` 与 `user/reset` 将配额暂停恢复与端口查询合并在同一 `Immediate` 事务内（查询失败整体回滚，管理员重置一并恢复无 `forward_port` 的 `quota` 暂停转发）；`reconcile` 终局 `NotOwned+Open` 入队失败改为显式报错并记录 warn，同步失败提示文案统一为“已完成活跃端口解封/入队处理”；`user/update` `tunnelIds` upsert 显式注明有意保留 `user_tunnel.status`（防止改配额误重开手动禁用授权）；手动恢复入口不再依赖 agent `forward_port` 行：`unblock_open_ports_on_node` 不再对 `external` 节点提前返回，并按 `forward_port` 或 `chain_tunnel` 关联候选恢复策略已允许的 `paused_reason='quota'` 转发（覆盖 external-only、direct-inbound 落地 agent 无 fp 行与无 fp 行情形），`tunnel/batch-redeploy` 按 `tunnel_id` 直接恢复，`forward/batch-redeploy` 在 `hop_nids.is_empty()` 前执行恢复且按 `owned_cnt` 判定 403 并把非管理员解封失败计入 `failCount`，`node/update`（`external -> agent` 与地址变更分支）同面恢复并收集兄弟 hop；`unblock_open_forwards_for_user`、`unblock_open_ports_on_node` 与 `user/reset` 对单行 `forward_port_desired_state` 错误改为显式传播回滚（不再静默跳过）；**发布签名公钥轮换（2027-01-02）**：因旧私钥丢失且本分支未合并发版，四处信任根（`release-public-key.hex`、`scripts/install-agent.sh`、`scripts/install-panel.sh`、`routes/node.rs` `RELEASE_PUBKEYS_PEM`）直接替换为所有者离线生成的新 Ed25519 公钥（指纹 `90604cf1...d07f05f1`）并移除旧钥，新增 `pinned_hex_and_embedded_script_pems_match` 自动一致性校验，更新 `RELEASE-SIGNING.md`（记录轮换原因与 OpenSSL 3 签名要求）；顺带修复 `node_update` 地址变更分支恢复单跳 external/portless `quota` 转发，以及无 `forward_port` 的 `quota` 转发在 `forward/batch-redeploy` 恢复成功后计入 `successCount`。

## v4.3.40 (2026-12-31)

- **升级动作清单**：升级前备份 DB 与 master.key；先升面板、再用一键升级把 agent 升到同版、浏览器硬刷新一次。R-03 early unit 启动自检：agent 升到同版后重启 agent，确认探针的 `flyx-fw-early.service` 未装/未启用告警消失（启动时自动补装/更新，不再滞后一版）；若探针明示无权限，按提示在该节点重跑一次安装脚本


- **防火墙复核修复 R-01~R-16（行为变化）**：`last_error` 装箱不再整条丢弃超 512 字符的真实失败段、低优先级警告不再挤占失败标记预留；agent 启动时自检补装/更新 `flyx-fw-early.service`（存量自升级不再滞后一版，无权限时明示重跑安装脚本）；回滚不再闪弹风险汇总窗或毒化去重、撤销 SSH 确认不抢焦、单行已知悉互斥、确认/应用/回滚/接管后关窗列表徽标收敛、pending 期不污染徽标、离线徽标文案统一、未装 nft 不误报无权限；周期对齐在 SQL 内按失败/到期过滤且只选在线节点（健康/离线节点不再饿死失败重试）；安装脚本拒绝 `data_dir` 为 `/`/`//`/home/root 下路径且 symlink 检查先于读取；干净 apply/confirm 清除旧自动回滚提示，超长警告不再截断误判红色错误，临时端口回收持久化失败可重试，规则名角括号转义不再跨段吞错误；待确认过期/回滚同步裁剪候选已知悉

## v4.3.39 (2026-12-31)

- **升级动作清单**：升级前备份 DB 与 master.key；先升面板、再用一键升级把 agent 升到同版、浏览器硬刷新一次。SSH 手动密钥登录确认需重新确认一次，部分风险警告已知悉会重新提示一次；存量配置含空白来源元素或 `0.0.0.0/0`/`::/0` 时同步报错并保留旧规则，需清理为具体网段（任意来源留空）后重新应用；存量节点 `flyx-fw-early.service` 由 agent 自升级自动补装/启用，无需重跑安装脚本。旧 nft（如 KFC 的 1.0.9）升 agent 同版后确认防火墙应用正常


- **防火墙审计复查 P2 四项（行为变化）**：①`last_error` 512 字符上限改按 segment 整段装箱——错误段优先、至少保一条含失败标记的整段，警告/通知整段保留或整段丢弃、不再半截（半截警告段读回会误分类为错误）；单段本身超上限的失败仍截断保留并保住失败标记，存量警告的保留预算不变。②安装脚本两形态（`install-agent.sh` 与面板一键内嵌脚本）自定义 `data_dir`：递归 chown/chmod 前先检测目录顶层含非 flyx 文件则中止并明示（列出文件、要求改专用子目录或先移走，现有安装未改动），专用目录（含 flyx 状态文件/内核树/挂载点 `lost+found`，后者不参与递归 chown）照常；合法单段绝对路径（如 `/data`）放行，系统根与危险目录（`/etc`、`/usr/local`、`/opt`、`/tmp` 等）仍拒绝；`+ @ , = : ~` 等合法路径字符不再误拒（shell/sed/systemd/JSON 元字符仍拒，所有引用均为安全引用），agent 自升级 early unit 的同类字符集校验同口径。③Docker standard 模式转发去掉 `oifname docker0/br-*` 收窄：已发布端口 DNAT 在任意桥名（含自定义桥名）放行，仅在关闭自动放行转发时排除 FLYX DNAT mark；strict 模式的 oifname 镜像规则保留。④自定义面板端口时风险警告对 {6365, 自定义端口} 双端口都发（任意来源规则、来源受限转发的敏感目标与入口碰撞），与敏感端口扣除集一致
- **防火墙审计修复 Batch 4（规则渲染/回收/sshd 解析/面板与前端一致性，行为变化）**：nft comment 按字节截断（长中文规则名不再超 128 字节上限整表被拒）；Docker strict 模式镜像 any 协议用户规则到桥出口（any 黑名单不再对已发布端口失效），standard 的 DNAT 放行关闭自动放行转发时排除 FLYX DNAT mark（复查 P2 后不再收窄到 docker0/br-*，见下）；SSH 来源规则指纹计入规则顺序（**手动密钥登录确认需重新确认一次**）；ICMP echo 只计量/放行 echo-request 且改 `meta l4proto icmpv6`（带扩展头包不再绕过）；信任网卡 forward 只认入方向（外部未请求流量不再转发进 tailscale0/wg0）；来源列表含空白元素（`[""]`）明确拒绝——**存量配置含空白来源元素时同步报错保留旧规则，需清理后重新应用**。agent 持久化 state 与 early 片段一致回滚；启动/heal/确认重应用不再重复 mint 存量连接收紧通知；探针先回收过期临时放行再判篡改；临时回收只删过期项（并发未过期测速放行保留）、回收后清存量连接与自身失败段、受限临时放行在关闭自动放行入站时也参与收紧清理；reaper 超 1 小时到期分片等待不再睡过头；探针 host key 校验形态（空/符号链接/权限错自动修复或原子重生成，生成走临时文件+rename）。内核 start/stop/restart/remove 后自动同步已确认防火墙（停/删内核的托管端口及时撤下）；旧 agent 门在托管范围覆盖 SSH/面板/stats 敏感端口时也降级警告；面板实际监听端口（SERVER_ADDR 非 6365 时）纳入敏感扣除/警告/转发拒绝；周期对齐单飞且按最旧到期优先（>200 台不再饿死）；各路径 plan 填入探针 SSH 端口（预览脚本/警告/门与 agent 渲染一致）；ShadowTLS 包裹的 Shadowsocks 只自动放行 TCP。sshd 配置读取限普通文件+有界（FIFO/`/dev/zero` 不再挂死/OOM）；glob 字符类转义 `\]` 忠实处理、目录段 glob 不再当字面路径、glob 命中按字节序（C locale）；Match 条件保守判定：认 `version`（OpenSSH 10.0+）与 `criterion=pattern`、模式级否定，ssh_config 专属条件（canonical/final/exec/tagged/command/sessiontype）与 `!User` 形态判未知不猜（sshd 本身拒绝后者）；Include 绝对路径不可读归配置不可读不回退判定；警告指纹切片含规则/转发名、ACME 指纹与顺序无关（**部分已知悉可能重新提示一次**）；已知悉/SSH 确认不再刷新 updated_time 拖慢对齐，未配置节点撤销已知悉不再建空行；显式空警告快照 `[]` 不再回退数存量警告段。前端：启用开关副作用移出 setCfg updater（StrictMode 不再双 toast）、敏感端口警告排除纯 UDP 规则/转发、待确认期间应用响应警告立即进弹窗、SSH 确认失效与探针错误同时明示、离线已启用节点徽标 tooltip 不再误报未开启。安装脚本两形态：`flyx-fw-early.service` 纳入符号链接拒绝；现有 config 自定义 `data_dir` 被解析校验并贯穿 mkdir/chown/回滚/两 unit 路径与重写配置（非法值明确拒绝）
- **防火墙审计修复 Batch 2（面板告警/状态一致性与并发竞态，行为变化）**：后台同步被 agent 拒绝时统一记 `后台同步防火墙失败：…`，`nftables 规则预检失败`/`应用防火墙规则失败`/`安全拦截：`/`已暂停同步` 纳入失败标记，漏报徽标/通知与重试退化 30 分钟修复；待确认已过期（放弃确认/传输中断）的已确认节点重新纳入周期对齐，不再永久跳过。`last_error` 512 字符上限改分级预算（真错误优先、旧警告/通知后置单独截断），长存量警告不再把失败标记挤出上限。防火墙 GET（及预览的密码检测撤销、引用节点变更注记）持 per-node 锁执行探测+落库，警告快照写入与已知悉修剪包 SQLite 事务，并发 apply/confirm/已知悉不再被覆盖或误剪。离线已知悉先把存量警告段种子化进快照，未确认的旧警告不再从节点列表消失；确认后先探测 SSH 端口/认证再算快照，待确认期间的 SSH 已知悉不再被裁剪、已被新配置修复的旧 SSH 警告不再拷贝，未探到时 SSH 类已知悉免修剪。旧 agent 门对禁用配置直接放行：有受限 iperf 临时放行时也能关闭防火墙，禁用后不再产生/展示 `old_agent_degraded` 幽灵徽标且关闭时清快照。备份导入覆盖节点时一并清旧机 `last_error`/`last_applied_hash`/待确认过期时间，恢复后不再立即挂旧报错。存量警告种子化/合并按警告实例（规则名+端口）去重，同类不同端口的 SSH 警告不再互相吞掉；accept 策略探针失败的后台同步保留不可确认的 SSH 快照条目。未确认候选回滚后清其已知悉（同危险配置再启用重新提示，已确认配置的已知悉保留）；SSH 密钥登录确认设置/撤销（含密码检测撤销）后立即刷新警告快照与徽标，不再等下次刷新/同步
- **防火墙审计修复 Batch 3（前端交互与弹窗竞态，行为变化）**：60 秒确认倒计时改以 agent 上报的相对剩余秒数 `rollbackInSecs` 为锚（探针新增该字段，旧 agent 回退墙上时钟且到期只重探一次），浏览器时钟快于 agent 时不再 1 秒闪烁并刷 RPC。防火墙弹窗全部异步动作、断线重试定时器与已知悉/SSH 确认回调统一用会话 generation 防串台，切节点/关闭完整重置表单与忙碌状态，探测失败时不再渲染上个节点残留表单、预览/应用禁用并可重试。弹窗向节点列表回传完整徽标字段（启用/确认/已配置/徽标/真故障/未已知悉数/最近错误），已知悉、全部已知悉、SSH 密钥登录确认、确认保留、应用后列表徽标立即同步，关闭弹窗时按需静默刷新列表。自动风险汇总弹窗只对后端已应用的可确认警告触发，本地编辑态合成警告（如清空 SSH 来源框、首次开启、撤销密钥确认时）只行内提示不再抢焦弹窗。`sshd -T` 失败靠配置文件判定 key-only 且无其他警告时，折叠弱提示区照常显示判定说明与探针错误。汇总弹窗「全部已知悉」与单条已知悉/SSH 确认互斥禁用，不再并发竞态。旧面板徽标回退正则补全全部失败标记，徽标按钮无障碍文案按异常/警告/未配置/离线区分；无 nftables 权限时应用按钮禁用并明示；应用响应补 `sshKeyLoginConfirmationStale`，手动确认被新配置失效立即显示；来源判空统一按 CSV 解析，纯 `,`/`;` 不再隐藏任意来源警告
- **防火墙审计修复 Batch 1（锁死与核心规则安全，行为变化）**：清除/卸载宿主防火墙时同时删除开机早期片段 `firewall-early.nft` 并在卸载时禁用 `flyx-fw-early.service`，已删除的 drop 策略不再于重启后复活。per-source 限流与 ICMP echo 的动态 set 加 `timeout` 并改 `update @set`（second/ICMP 1m、minute 5m、hour 2h），伪造源填满 65535 条后不再永久 fail-open。来源 CIDR 拒绝 `/0`（任意来源请留空；全部协议 any 规则必须限制具体网段）——**存量配置若写了 `0.0.0.0/0`/`::/0`，升级后同步会报错并保留旧规则，需改为空来源或具体网段后重新应用**；警告与 SSH 防锁死检查同时把存量 `/0` 按任意来源计。用户自定义规则（drop 黑名单、SSH 限流）改在 DNAT mark 放行之前判定，本机转发/同机 DNAT 不再绕过；重定向放行加 `ct state new`，来源解析为空的转发不再生成空 prerouting 链与 mark 放行。转发 `allowed_sources` 重叠 CIDR（如 `10.0.0.0/24` + `10.0.0.5`）渲染前合并，不再因 nft `conflicting intervals` 整表应用失败。`flyx-fw-early.service` 补 `After=local-fs.target`/`RequiresMountsFor=`/`Conflicts=shutdown.target`，独立 `/var` 分区未挂载时不再静默跳过；agent 自升级成功后自动补装/启用该 unit（存量节点无需再重跑安装脚本），已确认开启防火墙但 unit 未启用时探针明示告警。规则名花括号不再进入 nft comment 且 listing 解析剥离引号串，含 `{`/`}` 的规则名不再致盲自愈/篡改检查
- **SSH 认证判定收紧（行为变化）**：`sshd -T` 解析认 OpenSSH <8.7 的 `challengeresponseauthentication` 拼写；回退解析中 `ChallengeResponseAuthentication` 与 `KbdInteractiveAuthentication` 取值冲突时按密码开启判，不再凭 `no` 一侧误判 key-only。`Match all` 按覆盖全局的 Match 块处理（其内开启密码/Include 覆盖全局 `no`、非 Match 指令非法），不再当作回到全局作用域静默丢弃——仅靠 `Match all` 内 `no` 关密码的配置回退判定不再确判 key-only（`sshd -T` 正常时不受影响）

## v4.3.38 (2026-12-31)

- **升级动作清单**：纯界面版，先升面板、浏览器硬刷新一次即可；agent 同版升级可随一键升级一起做（不升不影响本版界面）。打开防火墙面板时未确认风险警告弹汇总窗，点「全部已知悉」一次确认本机全部，之后收起为一行弱提示


- **防火墙面板界面收起（行为变化）**：打开防火墙面板时仅在有未确认风险警告时弹汇总窗逐条列明，「全部已知悉」一次确认本机全部可确认警告（逐条走既有已知悉接口、仍按配置指纹绑定，配置变化后重新弹窗提示），关闭后警告收起为一行弱提示「已确认 N 项风险」可展开逐条撤销；已确认警告不再弹窗、不再占橙色大框，弱提示（notices）一并折进展开区。真故障不进已知悉，照常红框 + 列表徽标。移除「本机角色」与「防护分层」常驻说明块（落地中转白名单等真风险已在风险警告中）。SSH 任意来源并入风险警告条目：删绿色「已确认 SSH 密钥登录」整块与管理来源快捷填充区（顶部状态标签保留，手动确认的撤销入口在展开区），收紧来源直接在自定义规则的 SSH 行填来源 IP/CIDR，手动确认密钥登录按钮在警告条目内。不做全服务器批量已知悉

## v4.3.37 (2026-12-31)

- **升级动作清单**：升级前备份 DB 与 master.key；先升面板、再用一键升级把 agent 升到同版、浏览器硬刷新一次。KFC 等节点升 agent 同版后看 SSH 任意来源警告是否自动消失（配置回退判定确判 key-only 时标注「已按 sshd 配置文件判定」），未消失时防火墙弹窗会明示探针失败的具体原因与修复办法，按提示修复或点「已确认密钥登录」手动确认；ACME 80 常开等风险警告可逐条点「已知悉」，确认后节点列表「防火墙提示」徽标消失。警告已知悉不随备份携带，备份恢复后会重新提示、需重新确认


- **SSH 认证探针失败原因明示 + 配置回退判定（修复）**：同版 agent 的 `sshd -T` 失败时不再只报「旧 agent 或 sshd -T 不可用」——agent 捕获两次 `sshd -T`（普通 + 探针 host key 重试）的 stderr 并分类上报（特权分离目录 `/run/sshd` 缺失——旧版 OpenSSH 如 Ubuntu 22.04 在目录缺失时 `sshd -T` 直接 fatal、特权分离用户缺失、host key 加载失败、探针 host key 生成/加载失败（既有探针 host key 损坏时自动重新生成一次并重试）、配置不可读、配置语法/未知指令、权限不足、sshd 不在可信目录；stderr 摘录过滤控制/双向文本字符），防火墙弹窗明示具体原因与修复办法；旧 agent 无此字段时才保留原笼统文案。仅回退白名单内失败（与配置有效性无关的特权分离/host key/权限类、探针 host key 生成/加载失败——后者还须普通 `sshd -T` 的失败本身属特权分离/host key/权限类，普通运行已报配置语法错误等时探针失败不放行回退、且上报不掩盖普通运行的错误；以及 `sshd -T` 已运行接受配置但输出缺认证字段）时 agent 才回退按 sshd 语义解析配置文件判定认证方式（Include 内联展开顺序、引号参数剥引号、glob 字符类与点文件规则与 sshd 一致（转义显式点 `\.hidden.conf`、字面星 `\*.conf`、字符类内转义范围端点如 `[a-\z]` 均按 glibc glob 忠实展开真读），目录段 glob、畸形 glob、POSIX 字符类（如 `[[:alpha:]]`）/字符类显式点（如 `[.]hidden.conf`）/尾斜杠 pattern、Include 目录 entry 错误或非 UTF-8 文件名等无法忠实展开的形态判未知/扫描不完整、不漏读不多读不猜（auth 回退与 Match 扫描同口径）、首个取值生效、`ChallengeResponseAuthentication` 别名、默认值 password/kbd/pubkey 均为 yes、`Match` 块及条件 Include 内开启密码强制判密码开启（认证状态判 `password_enabled`、手动确认不能盖过，回退判定未知时同样如此）且其内 `Match all` 不恢复全局判定），能确判 key-only 的自动判定成功并标注「已按 sshd 配置文件判定」；配置语法错误/未知指令、`Match` 内非法指令、配置不可读、sshd 不存在时不回退判定、一律未知不猜（运行中的 sshd 可能在用旧配置），仍可手动确认密钥登录。`sshd -T` 判 key-only 但 Match 扫描未能完整覆盖配置链（文件不可读/过大、Include 超限或无法解析）时保留 SSH 任意来源警告并明示原因，不静默抑制
- **防火墙警告分级与已知悉（行为变化）**：真故障（预检/同步/恢复失败、来源解析为空等）保持红框 + 节点列表徽标；风险警告（ACME 80 常开、SSH 任意来源、落地未开中转白名单、Docker 标准放行、accept 默认策略、信任网卡、敏感端口任意来源、本机转发敏感目标、自动放行敏感碰撞）单独弱提示区展示，不再混进「最近错误」红框，存量 `last_error` 中的警告段自动分区迁移（含旧 agent 降级警告尾段、conntrack 收紧通知归弱提示，规则/入站名含「；」不误切）。风险警告可逐条「已知悉」确认（按节点持久化、绑定配置指纹：ACME 入站集合/端口/来源、SSH 规则与认证状态、信任网卡集合等变化后失效重新提示），确认后降弱提示且节点列表「防火墙提示」徽标消失；徽标只由真故障 + 未确认警告触发。警告消失后其已知悉记录自动修剪，同配置切片警告重现时重新提示、不复活旧确认；备份导入覆盖节点时清除已知悉与警告快照（与 SSH 手动确认一致，恢复后重新确认）。离线/未探到 SSH 端口时重算保留快照中的旧 agent 降级、存量不可确认警告与 SSH 相关警告，不静默清徽标。待确认候选期间 GET 不存警告快照、也不清 `last_error` 中的存量警告段，候选回滚后警告不消失，快照真正存入后才迁移清理；其余写 `last_error` 的路径（应用进待确认/被拒/传输失败、待确认引用来源变更注记、确认时计划构建失败或无已确认配置、后台同步失败含计划构建失败、SSH 密钥登录确认、agent 配置采纳）同样在快照真正存入前保留存量警告段，确认/立即应用/后台同步成功则先把无法确判 supersede 的存量段种子化进快照、存入成功后才清理，存量警告不再被任一路径静默剥掉。不可已知悉的警告（旧 agent 降级、存量无法绑定指纹的警告段）明示「需修复后消失」。agent 侧事件通知（启动恢复/heal/确认/回滚/接管、conntrack 收紧）保留弱提示通道展示，不再被后续同步清掉。SSH 任意来源在手动确认密钥登录后仍自动抑制（全链路核对），已知悉是其之外的显式接受风险通道，认证状态由未知变为密码开启时重新提示

## v4.3.36 (2026-12-31)

- **升级动作清单**：升级前备份 DB 与 master.key；先升面板、再用一键升级把 agent 升到同版、浏览器硬刷新一次。本版修复上一版引入的 flush set 回归：旧 nft（如 KFC 的 1.0.9）机器升 agent 同版后重新应用一次防火墙确认应用成功，并顺带看 SSH 任意来源警告是否在 agent 上报 sshd 认证方式后自动消失（未自动消失可点「已确认密钥登录」手动确认）


- **防火墙/quota 表旧 nft 兼容修复（上一版回归）**：上一版为重置限流桶在脚本末尾同事务 `flush set`，但旧 nft（如 1.0.9）在解析/预检时按内核现存规则解析 set 名，同文件刚声明、内核尚不存在的 set 报 `No such file or directory`，整份规则被拒、应用与启动恢复均失败（旧规则保持）。现 `flyx_fw` 与 `flyx_quota` 改为整表 delete+recreate 原子替换（与内核表既有形态一致）：限流 set 随表删除重建，桶重置、收紧速率生效、填满不永久 fail-open 的语义不变；quota 封锁端口改为 set 内联 elements 声明，不再同文件 `flush set`/`add element`。首次应用、重复应用与预检在旧/新 nft 均可

## v4.3.35 (2026-12-31)

- **升级动作清单**：升级前备份 DB 与 master.key；先升面板、再用一键升级把 agent 升到同版、浏览器硬刷新一次。SSH 密钥登录警告自动判定需 agent 同版上报 sshd 认证方式，旧 agent 期间可用「已确认密钥登录」手动确认。nftables 1.1.0 机器（如 KFC）升级后重新应用一次防火墙确认 meter 修复生效。状态页公开访问需在 Cloudflare 规则豁免 `/status/*` 与 `/api/v1/public/status*`，否则非白名单访客会被 CF 规则拦下

- **防火墙限流 meter 重复应用失败修复**：ICMP echo 与规则 per-source 限流此前用旧 `meter 名称 { ... }` 语法，nftables 1.1.0 将其翻译为命名动态 set 后拒绝重加同名 meter（`meter 'icmp_echo_v4' overlaps an existing set`），而 `flush table` 不删命名 set，故该版本机器第二次应用防火墙必在预检失败、新设置不生效（旧规则保持）。现改为显式声明同名同类型动态 set 并以 `add @set { ... }` 引用，与存量 meter 生成的 set 幂等合并，存量机器一次应用即修复、重复应用在所有 nft 版本均可；限流语义（per-source、IPv6 /64 聚合、跨行共享预算）不变

- **状态页纯白修复（行为变化）**：内置状态页主题此前与第三方主题一样被沙箱 CSP（`sandbox allow-scripts` 无 `allow-same-origin`）置于不透明源，共享前端模块（站点配置、主题注册表、会话提示）的 `localStorage` 访问抛 `SecurityError`，首帧前整页纯白。现按实际下发主题判定：内置主题（含管理员预览 `/status-preview/default/`、选中主题消失回退内置）改用面板 CSP、同源运行；第三方主题（在线与预览）保持沙箱不透明源，不能借管理员会话调用面板 API。前端全部 `localStorage`/`sessionStorage` 访问改走安全封装（传存储类型而非 Storage 对象，受限环境降级为无持久化、不再裸抛），含面板主前端同类裸访问。设置页状态页卡片新增 Cloudflare 提示：公开访问需在 CF 规则豁免 `/status/*` 与 `/api/v1/public/status*`，否则非白名单访客会被 CF 规则拦下

- **SSH 密钥登录免任意来源警告（行为变化）**：agent 探针随 `sshd -T` 上报 sshd 认证方式（非 root agent 读不了 0600 的真实 host key 时，自动用 agent 数据目录里的一次性探针 host key 以 `-h` 重跑 `sshd -T`，否则检测恒为未知）（`passwordauthentication` / `kbdinteractiveauthentication` / `pubkeyauthentication` / `permitrootlogin`，旧 agent 不上报即未知）；检测到密码与键盘交互登录均禁用且公钥登录开启（key-only）时，防火墙弹窗的「SSH 对任意来源开放」红框、首次启用横幅的管理来源要求、预览/应用/后台同步的 SSH 任意来源风险警告与节点列表提示统一关闭，改为弱提示知悉条（任意来源放行+限流，未配置限流时明说），管理来源填写区收起为可选收紧项。agent 无法检测时（旧 agent 或 `sshd -T` 不可用）保留红框并提供「已确认密钥登录」手动确认，确认按节点持久化并绑定当时的 SSH 端口集与来源规则指纹，端口集或 SSH 来源规则变化后失效重新提示，可撤销；检测到密码/键盘交互登录开启时红框保持且不许手动确认盖过，已有手动确认会被撤销；`sshd_config` 的 `Match` 块（含 Include 文件）里开启密码/键盘交互登录同样按密码开启处理（`sshd -T` 无连接参数时看不到 Match 块，全局 key-only 不能盖过它）。备份导出/导入不带手动确认，恢复后需重新确认；其余敏感端口/转发/中转警告不受影响

## v4.3.34 (2026-12-30)

- **升级动作清单**：升级前备份 DB 与 master.key；先升面板、再用一键升级把 agent 升到同版、浏览器硬刷新一次；升级后**逐台确认防火墙是否启用**（默认关闭的节点不会因升级自动开启，见下）；early-boot 开机早期 nft 保护需在存量节点**重跑一次安装脚本**（一键升级 agent 不装 systemd unit）才生效；外部入口/云安全组仍需在云厂商侧自管（见下分层说明）

- **防火墙默认关闭明示（行为变化）**：新节点防火墙仍默认关闭，但不再静默——节点列表加「防火墙未启用」徽标、节点页与防火墙页顶部横幅明示未受保护、安装引导流程增加启用防火墙步骤；存量未启用节点同样被标出，逐台确认后启用或明知保留
- **落地节点 relayOnly 联动白名单（行为变化）**：落地（relayOnly）节点的入站白名单与防火墙规则联动生成，不再两处手填对不上；relayOnly 节点未启用防火墙时给出未保护警告，明示其入站端口对任意来源开放
- **SSH per-source 限流 + 防锁死（新增）**：SSH 新连接按来源限流（IPv4 按 /32、IPv6 按 /64 计量，防单源爆破刷连接）；启用/变更前用 `sshd -T` 检测实际 sshd 监听端口与配置，规则覆盖全部 SSH 端口；来源集合变更时暂停收紧并提示确认，避免把管理员自己锁在外面；旧 agent 不支持新规则时面板明示并阻断下发，须先同版本升级 agent
- **敏感端口扣除（行为变化）**：面板端口 6365 与 stats 端口从防火墙任意来源放行集合中扣除，不再被托管规则顺带对公网开放；任意来源转发（DNAT/relay）指向 6365/stats 的规则被拒绝生成，避免绕过面板仅回环监听的形态
- **managed 规则按 transport/listen 收窄（行为变化）**：托管放行规则按入站实际 transport（tcp/udp）与 listen 地址精确生成，不再 tcp+udp 双开、不再对具体监听 IP 的入站全接口放行
- **Docker 模式默认 strict（行为变化）**：新装/新启用防火墙的 Docker 场景默认 strict 模式；存量 standard 模式不自动切换，但持续显示警告提示收紧到 strict
- **iperf 临时放行过期回收（修复）**：测速临时放行端口到期后在所有路径（正常结束、异常、agent 重启对账）都被回收，不再残留任意来源放行
- **early-boot nft 保护（新增，存量需重跑安装脚本一次）**：新增 `flyx-fw-early.service`，在 network-pre 阶段、agent 启动前用持久化的早期规则恢复 nft 表，消除开机至 agent 启动窗口的无保护期；存量节点一键升级 agent 不会安装该 unit，须重跑一次安装脚本；unit 处于 failed 时 agent 明示告警、当前表由 agent 恢复/对账兜底
- **反欺骗与 ICMP 收窄（行为变化）**：入站反欺骗（antispoof）规则收窄到确属本机地址的伪造源；ICMP 放行收窄到必要类型，不再整协议任意放行
- **外部入口自管 + 云安全组分层说明（文档/引导）**：外部入口（云安全组、外部 relay/转发机）不在 flrx 托管范围内，面板明示分层：云安全组管入口侧、节点 nft 管本机侧，两层都要收紧才算完整；安全组未收紧时节点侧规则不能替代
- **残余：ACME 80 常开警告**：ACME HTTP-01 需要的 80 端口目前常开任意来源（未做仅签发窗口临时放行），面板给出警告明示；不需要 HTTP-01 的节点可关闭对应入站/改 DNS-01 后手动收紧

## v4.3.33 (2026-12-30)

- **升级动作清单**：先升面板、再用一键升级升 agent 到同版、浏览器硬刷新一次；升级前备份 DB 与 master.key。sing-box 订阅客户端最低 1.14；内核超已验证最高线（sing-box 1.14 / Xray 26.12 / Mieru 3.41 / Snell 6.0）或 prerelease 安装须显式确认；旧 agent 无 staged check/回滚保护，须同版本升级

- **内核 staged apply + 自动回滚（行为变化）**：四内核（xray/singbox/snell/mieru）下发改 staging 校验后切换——新二进制哈希校验后先落 staging，用新二进制对新配置跑校验（xray `run -test -c`、sing-box `check -c`；snell/mita 上游无离线 check 命令，改回环临时端口试启动探活、其余配置逐字保留），校验通过才快照上一版二进制+配置+meta 三件套（`.flyx-prev`，只留一代）并交换文件、meta 最后写入；同版本纯配置更新同样先校验。校验失败不停止旧进程、旧配置继续运行，原因记入内核 last_error；切换后启动/settle 失败自动回滚上一版一次并重启旧版，last_error 明示回滚。agent 重启发现上次切换未成功启动（meta pending 标记）且启动失败时同样回滚三件套。校验以每内核降权身份运行、固定 argv 无 shell、20 秒超时、输出截断；快照失败（如存量目录属主形态不允许读取）时明示降级为无自动回滚继续切换，不静默。注意：校验失败的配置不会生效（含删除最后一个 Mieru 用户这类撤销类变更），需按 last_error 修复后重新同步，或删除/停用入站（停用下发不走校验门、直接停止）
- **内核版本兼容门（行为变化）**：四内核各定已验证最高版本线——sing-box **1.14**、Xray **26.12**、Mieru **3.41**、Snell **6.0**（以当前渲染实际适配/实测版本为准）；min/max/已知坏版本区间同一数据结构（当前无已知坏版本硬拦截区间，结构与测试已备，后续坏版本一行数据即可全路径拦截）。高于已验证最高线或 prerelease（含上游标 prerelease 的 release）安装须显式确认（安装弹窗勾选 + API `confirmRisk` 强制）；`latest` 解析到超上限/预发布时不静默安装，弹窗明示解析出的具体版本、确认后装该具体版本。低于最低线（Xray <26.5.9）与已知坏版本硬拒绝。存量已装超上限不强拆：升级迁移时存量版本自动记为已确认继续同步，内核页与入站预检只提示；备份导入/恢复的内核版本不带确认（超上限/预发布导入后同步暂停并提示，须在内核页重新确认；已知坏/低于最低线不导入并在导入报告列明）。同步与面板缓存下发路径同受此门，未确认版本不下发到节点、运行中内核不受影响
- **内核弃用警告采集上报（新增）**：agent 解析四内核日志中的 deprecation 警告（sing-box 为主，xray/mieru/snell 同口径；控制字符/ANSI 剥离、URL 去除、字段与消息截断、每内核封顶 20 条），随遥测上报面板，内核页展示；通知事件新增「内核弃用警告」，同内核同字段同版本只通知一次（已报状态落库，面板/agent/内核重启不重报；内核版本变化后可再报），可在全局与单机通知设置中开关
- **实测二进制版本与漂移明示（新增）**：agent 启动后跑固定 argv 版本命令实测二进制版本（sing-box/xray/mita `version`，2 秒超时、降权身份、按二进制哈希缓存持久化；超时/解析失败诚实报 unknown；Snell 无已核实版本命令、恒报 unknown 不猜），面板与记录版本比对，不一致时内核页明示漂移
- **lastError 取本次日志尾（行为变化）**：内核启动/settle/退出错误取本次启动新增日志最后数行（不再只取最后一行、也不混入上次运行日志），unknown field 字段名等关键细节保留；150ms 后才退出的内核不再被泛化 `process exited` 覆盖已有日志错误（只追加退出状态）；面板侧截断改头+尾保留，不再砍掉尾部关键行
- **链式出站源内核版本门（行为变化）**：源 sing-box 版本不足以表达目标协议时同步报错给理由、不照发无效出站——AnyTLS 目标需源 ≥1.12、Naive 目标需源 ≥1.13、Hysteria2 目标带 bbrProfile/gecko obfs 需源 ≥1.14；入站预检同口径列为同步阻断
- **Mieru 字段版本下限（行为变化）**：按 mita 官方 proto 引入版本设门（渲染与预检同口径，存量列出）：dns.dualStack ≥3.11、trafficPattern ≥3.28、trafficPattern.padding ≥3.34、lowEntropy ≥3.35、listenIPAddress（具体监听 IP）≥3.37、tcpFragment target/minLen/maxLen/maxFragments ≥3.41；低于下限同步阻断并指明字段与所需版本，升级内核或删字段解除。注意 Mieru 3.41 服务端强制 user hint，mieru ≤3.30.1 / mihomo ≤1.19.23 客户端连不上 3.41 服务端（客户端兼容问题，非服务端缺陷，未设拦截）
- **Xray scMaxEachPostBytes 门（行为变化）**：高级配置任意嵌套（xhttpSettings/.extra/downloadSettings）中 `scMaxEachPostBytes` 为 0、以 0 开头的范围串（如 `"0-1000000"`）或倒置范围时保存/渲染拦截、存量入站预检列为同步阻断（新版 Xray 启动即拒此类取值，要求 0 < 起始 ≤ 结束）

- **内核安装 sync 失败回退期望版本（行为变化）**：安装/升级同步失败（渲染、下载、校验、启动、回滚）时面板 DB 期望版本自动回退到 agent 实报/实际运行版本，任意入站保存不再反复重试坏升级；修复后须在内核页重新安装/升级才再尝试目标版本。成功才推进 installed/applied；遥测 applied_hash 只在内核实际运行（或按要求停止）时推进，失败/回滚不推进。首次安装无上一版可回退时保留期望版本待重试
- **内核预防第二轮复查修复（3 项 P2）**：①停用/无入站 sync 不再失败——agent 对 disabled（或 snell/mieru 无活跃入站）下发跳过版本不一致/无下载规格/二进制哈希复验的硬失败，停进程与配置照常落地，`installed_version` 保持旧值（从未装过保持空、不假报已装），期望版本记入 meta、首次启用同步时经校验门真安装；无入站预装 snell/mieru 不再报错、面板期望版本不再被回退。②covered-pin 不再绕过 prerelease 确认——上游 release 的 prerelease 标志随 pin 持久化（新配置键 `kernel_release_prerelease`，备份不导入该键），已 pin 版本安装时读标记判定、同步/预检/内核页同口径拦截已知无后缀 prerelease；无标记时 best-effort 查官方 Release 学习并持久化标志；管理员 pin 与官方 digest 冲突即显式覆盖（自定义/镜像构建），按 pin 继续安装、官方 prerelease 标志不适用被替换的资产（不拦截、不落标记，xray 26.5.9 本身即上游 prerelease 且为面板最低线），部分 pin 冲突同样保留 pin 架构、其余架构以官方 digest 补齐，畸形 pin/digest/tag 才硬拒；pin 与官方 digest 一致时查到 prerelease 仍须显式确认；查不到（离线/GitHub 不可达/限流）不硬拒正常安装——管理员手动 pin 本身即对该版本的显式信任，已验证线内无后缀版本离线照常安装，超已验证线/带 prerelease 后缀/低于最低线/已知坏版本仍按门拦截；非 covered 路径（latest/未 pin 版本）查不到或标志缺失仍 fail-closed 报错/要求确认。③同一内核 sync 串行化——面板 per-kernel 锁覆盖渲染→下发→回写/回退全程，并发安装/入站保存/sync_all/上线自动同步不再交错，旧渲染不会覆盖新下发、失败回退只来自最新一代（CAS 仍防回退期间新记的期望版本）；不同内核仍并行，sync_all 按节点逐个取锁无嵌套死锁

- **sing-box 订阅（行为变化）**：`domain_strategy`（已移除字段）迁移为 `domain_resolver: {server: "local", strategy}`，带 detour 的节点不发（官方口径 detour 启用时其他 dial 字段全被忽略，不假装生效）；纯节点模式补最小 DNS + `route.default_domain_resolver`，不再悬空；geoip rule-set 的 `download_detour`（1.14 弃用、1.16 移除）迁移为顶层 `http_clients` + `http_client`，**sing-box 订阅最低版本抬到 1.14**；http/h2 transport headers 补发，grpc 带 headers 跳过给理由；导入认 `domain_resolver`（非 local server/额外字段给导入警告不吞）
- **mihomo/Stash（行为变化）**：ss 的 restls/jls 改官方 `plugin: restls/jls` + 正确 plugin-opts（含 restls-script、jls alpn），snell obfs-opts 补齐；socks/http 官方无 sni/alpn/client-fingerprint/ECH/wrapper 键，无法表达的组合跳过给理由不再静默直连，ss ECH 同样跳过；transport headers 补发（http-opts/xhttp-opts 全量、grpc UA 映射、h2/grpc 无法表达的 header 跳过）；**mihomo naive 实现**（protocol/sni/congestion-controller/udp-over-tcp(-version)/extra-headers/ca，需 mihomo ≥1.19.36，老核心整份被拒风险见客户端版本声明）；Stash dialer-proxy 放行（iOS/tvOS 3.2.5+/macOS 4.1+），链式落地不再对 Stash 跳过
- **客户端版本维度（新增）**：订阅 options 新增 `clientVersions: {mihomo,singbox,stash,surge,loon,qx}` 声明目标客户端版本，低于门槛的特性（mihomo naive <1.19.36、sing-box snell <1.14、Stash dialer-proxy <3.2.5）跳过给理由；下发响应带 `X-Flyx-Min-Client-Version` 与 `Profile-Update-Interval: 24`；未知显式 format 返回 400 不再回退默认
- **QX（行为变化，键名修正）**：VMess/VLESS TCP TLS 改 `obfs=over-tls, obfs-host=SNI`，WSS host≠SNI 跳过给理由；Reality 改官方 `reality-base64-pubkey`/`reality-hex-shortid` 并放行 vmess/trojan Reality；Trojan TCP `over-tls=true+tls-host+tls-verification`、WSS 只 `obfs=wss+obfs-host+obfs-uri`；pin 双键实现（`tls-pubkey-sha256` 优先、`tls-cert-sha256` 整证）；snell 不存在改跳过；mieru 放行（udp-relay+udp-over-tcp 同发）；hy2 去未文档化 upload-bandwidth
- **Loon/Surge/链接**：Loon Snell 仅 v4/v5 obfs none/http 其余跳过；Loon Mieru udp 语义修正、去未文档化键、port-range 跳过；Loon http+TLS 改 https 类型；文本格式 SS cipher 白名单（Surge/Loon 限 AEAD+2022、QX 另加 legacy chacha20，chacha ietf 映射），白名单外跳过给理由；Surge VLESS 放行 grpc/xhttp；URI 列表重名去重并同步 dialerProxy 引用；导入无认证 socks/http 不再填 admin，naive/mieru 缺 username 跳过；垃圾 pin 形状判 invalid 跳过；VMess XHTTP mode 往返
- **管线/节点组**：relay 克隆完整剥离 hopping 字段（portRange/hopInterval 等）；改名规则 `/regex/flags =>` 统一剥离并 honoured i/g，展开有界（节点名封顶 256 字节防 GB 拷贝）；指定节点模式订阅源节点不再被 explicitLines 全过滤；lines 策略移到筛选之后（prefer_relay 不再先丢直连）；nodeOrder 改稳定身份键（旧键前缀兼容）；地区识别 ASCII 词边界 + HK-01 代码前缀；options schema 校验（已知键类型/枚举，未知键容忍）与旧形态迁移；脚本错误文案改 fail-closed 真实说明，前端不再宣称任意 JS；loopback 入站 canDirect 前端口径与后端对齐（shareHost/acceptProxyProtocol）
- **模板**：URL 模板保存/检查抓取内容、每日自动刷新（失败保留旧内容记 last_error）；sing-box 非对象 JSON 模板不再 panic；重复组名保存拦截；builder 自定义规则校验报错不再静默丢弃，noncn 孤儿组实现为 FINAL；include-all/{all} 排除 info 与隐藏 relay；private 类别规则置首、region-only 补 CN 直连；删除模板清理订阅引用并提示受影响数；slot 由 format 派生，显式 format 不再被 UA 覆盖
- **订阅/备份/安全**：编辑/启停订阅不再清 sourceAll/inboundIds/sourceIds/userId（前端往返+后端缺失保留）；删组/入站/源/模板清理悬空引用，保存校验 selector 存在与重名；预览与下发一致（per-format 可下发/跳过理由、模板 kind 错配报错）；远程源解析节点上限 10000、警告 HashMap 去重、spawn_blocking，可用口径排除必跳过、骤降阈值收紧；备份含 node_inbound_relay 导出导入（旧备份警告需手动重建中继线）、明文备份掩码模板 content、导入数组/object 形态兼容、builderConfig 缺失不覆盖、导入恢复流量计数；全局 token/admin/global client 弱值校验，admin/global client 凭据加密存储（主密钥），订阅导入 uuid/password 弱值拒绝
- **残余（明说）**：Loon/QX XHTTP/gRPC 确切键名未核实不放行（跳过给理由）；订阅 token/uuid/password 仍 DB 明文（0600，已知结构性残余，哈希存储需 DB 迁移未做）；clientVersions 前端入口未加（后端 options 已支持）

## v4.3.32 (2026-12-29)

- **升级动作清单**：先升面板、再用一键升级升 agent 到同版、浏览器硬刷新一次；升级前备份 DB 与 master.key。面板内升级 agent 后重跑一次安装脚本更新 unit 放行 `99-zz-flyx-tune.conf`（迁移完成前调优仍由 agent 启动重应用兜底）。中间跳源限制自动模式默认生效（上一跳为 agent 时限源）；上一跳为外部入口默认不限，外部为 realm 类中继且出口 IP 已登记时在隧道高级设置改「强制」；旧 agent 忽略限制字段、不限源，须同版本升级；登记出口与真实出口不一致断流时把真实出口加进节点 extra_ips 或关闭源限制
- **中间跳 DNAT 源限制（行为变化，安全修复）**：多跳隧道中间/落地跳的 nft DNAT 此前无来源限制，任何人只要知道中间端口（如外部入口后自动分配的 ≥10000 端口）即可绕过入口直连中间/落地。现中间/落地跳默认按上一跳登记地址限制来源（`ip/ip6 saddr` 匹配上一跳的连接IP、server_ip/v4/v6、extra_ips（含 CIDR）、出口 IP；域名地址不解析、不计入），某地址族无登记来源时该族 DNAT 不渲染（按族 fail-closed），入口跳不受限。隧道新增三态开关「中间跳源限制」（高级设置，默认自动）：自动=上一跳为 Agent 时限制、外部入口不限（其真实出口未知）；强制=外部入口也按登记 IP 限制（仅当外部为中继/SNAT 且出口 IP 已登记时使用，否则会断流）；关闭=不限制（逃生口）。上一跳无任何登记 IP（全域名）时不限制但在节点 nft_error 明示警告，不静默放行。节点 extra_ips/出口 IP/server_ip 变更会自动同步下游跳。**升级注意**：限制字段旧 agent 会忽略，须面板与 agent 同版本升级才生效（旧 agent 时节点页 nft_error 会明示警告）；若上一跳真实出口与登记不一致（如多 IP 出口、NAT 后地址不同）导致断流，把真实出口 IP 加到该节点 extra_ips，或在隧道设置关闭源限制。存量隧道默认自动，升级同步后即生效；备份导入旧备份无此字段默认自动

- 调优 sysctl 持久化冲突修复（行为变化）：持久化文件改名 `/etc/sysctl.d/99-zz-flyx-tune.conf`，字典序排在 `99-sysctl.conf`（Debian/Ubuntu 指向 `/etc/sysctl.conf` 的符号链接）及绝大多数 `99-*` 文件之后，开机加载不再被存量用户文件覆盖。旧名 `99-flyx-tune.conf` 不再删除，而是保留为与新文件内容一致的镜像（同内容开机重复加载无害），降级/回滚到只读旧名的旧版 agent 仍可读到调优；agent 启动迁移、apply 与安装脚本都会把两文件按受管键并集同步为一致镜像：独有键保留、非受管键丢弃并记日志，header/skipped 标记只从含受管键的文件保留（无受管键文件的旧 header/profile/skipped 不复活；新文件有效但无 header 时保留旧文件的 header），冲突键与胜方在状态/apply/迁移日志/安装脚本输出中明说。冲突按修改时间判胜方——旧文件修改时间比新文件明显较新（>2 秒，整秒比较）时以旧文件为准，修改时间接近/一致（镜像同步双写）或新文件较新时以新文件为准。镜像一致按受管键值判定（header/顺序/空格/`00` 与 `0` 等写法差异不算不一致），一致时状态不再报迁移待完成、也不会清空镜像；仅含未知键、无受管键的文件会在启动迁移/安装合并时被清空（与安装脚本同口径），未知键不再开机加载。文件「非空」按解析出至少一个受管键判定（agent 与安装脚本同口径，脚本 grep 受管键），注释/未知键文件不遮蔽真调优；持久化文件存在但不可读时状态警告、apply 中止（防误抓首次快照），与文件缺失区分。启动时同时把有效配置（两文件并集）中与运行时现值不同的受管键重应用一遍（accept_ra 在 IPv6 forwarding 之前、值校验、未知键/非法值跳过并记日志），兜底 procps `sysctl --system` 最后读 `/etc/sysctl.conf` 与排序更晚文件的开机覆盖，不改动用户任何文件，失败只记日志不阻止 agent 启动；启动重应用不再把 forwarding=0（含 `00` 等非规范零值，按数值判零）写回现值 1（Docker/nft 转发共同所有，避免与随后的 nft 转发恢复抖动，状态仍以漂移明说、手动 apply 仍可写），Docker 存在时 accept_ra=0 同样不写回，持久化含 IPv6 forwarding=1 且 accept_ra=2 时无条件逐接口确保 accept_ra=2。apply 写新文件并同步镜像（镜像同步失败只提示不回滚，明说降级可能读到旧配置）；新文件写失败（如面板内升级 agent 后 unit 仍只放行旧文件）回退写旧文件并明说迁移待完成、按失败原因（unit 未放行/文件缺失/符号链接·非普通文件·多硬链接）给出处置，双文件都写失败明说重跑安装脚本；restore 按两文件并集恢复并清空两文件（已空/同 inode 视为成功）。安装脚本（面板一键与 install-agent.sh）预创建两文件、拒绝符号链接/非普通文件/多硬链接的调优路径（新旧同 inode 特判保留），双文件均含受管键时输出并集提示、冲突键与胜方；agent 写前同样校验硬链接数。override 扫描按 (dev, ino) 去重（`/etc/sysctl.conf` 与 `99-sysctl.conf` 同一文件只报一次并注明），分类按当前有效文件（仅旧文件有效时按旧名，`99-sysctl.conf` 等排序在后的文件明说开机可能先覆盖、启动重应用恢复），排序在前、排序在后与 `/etc/sysctl.conf` 均改为知悉说明（自动重应用、无需清理、手动 `sysctl --system` 后需重新应用调优或重启 agent 恢复），不再警告建议手动清理；运行时漂移警告保留并加恢复提示；调优未应用时文案按未应用措辞。持久化文件缺失/镜像未同步时状态警告提示重跑安装脚本（旧文件不可读只报不可读、不误报镜像为空；双文件皆缺失但有首次快照时明说重跑安装脚本预创建）；两文件不一致时 override 知悉文案明说有效配置为并集、agent 启动迁移同步镜像并重应用。卸载脚本先 stop/disable agent 再恢复 sysctl，解析前拒绝符号链接/非普通文件/第三硬链接的调优路径（新旧同 inode 且仅两链接除外），Docker 转发保护同样按数值判零
- 升级/降级提示：面板内升级 agent 后若调优提示迁移待完成（配置仍在旧文件），重跑安装脚本更新 unit 放行新文件，再重启 agent 或重新应用调优即完成迁移并同步镜像；迁移完成前 agent 每次启动仍会自动重应用调优值，无需清理本机其他 sysctl 文件。若旧 unit 只放行旧文件且旧文件已被删除，旧 unit 可能因 ReadWritePaths 路径缺失起不来、或 agent 在跑但 apply 双文件都写不进（新文件未放行、旧文件无法在只读父目录重建），需重跑安装脚本预创建两文件并更新 unit。降级期间旧版 agent 的 apply 或手动修改只写旧名 `99-flyx-tune.conf`：其修改时间明显新于镜像同步时，升级回新版（或重跑新版安装脚本）会按修改时间判旧文件胜出、把该配置并集采纳并同步镜像，不会被 `99-zz-flyx-tune.conf` 的旧镜像静默覆盖，状态/apply/迁移日志会明说冲突键与胜方；但降级期间重启开机时 `99-zz-` 仍排在旧文件之后加载、会先覆盖冲突键的运行时值，要等升级回新版 agent 启动重应用（或重跑安装脚本后重启 agent）才恢复降级期间的配置。手动改旧文件后若用 `cp -a`/备份恢复保留了旧修改时间、或在镜像同步后 2 秒内改动，冲突仍以新文件为准，请看状态页的冲突键与胜方说明确认。并集采纳无法区分「降级期间删键」与「新文件独有键」：降级期间旧版 apply 或手动从旧文件删除的受管键只要仍留在 `99-zz-flyx-tune.conf` 镜像中，升级回新版（或重跑新版安装脚本）时都会被并集复活并同步回旧文件；确要删键请在升级后重新应用不含该键的目标调优，不要只删旧文件里的键。胜负判定依赖本机系统时钟与两文件修改时间：降级期间系统时钟回拨、NTP 大幅校时，或任一文件修改时间被设到未来，都可能使旧文件不满足「明显较新」或误判胜方；校时后请以状态页的冲突键与胜方说明为准，必要时在新版重新应用调优确认双文件镜像。降级到旧版 agent 后其 restore 只清旧名文件，清不掉 `99-zz-flyx-tune.conf`，重启后调优仍会被新文件加载；需手动删除该文件，或重跑新版安装脚本后再恢复/卸载

## v4.3.31 (2026-12-29)

- 调优警告修复（行为变化）：无首次快照的旧调优机器重新应用时，`nf_conntrack_max` / `nf_conntrack_tcp_timeout_established` 等可选上限键不再因运行时值等于旧持久化值被排除出参数（此前误走切档、无快照且 hashsize 不可读时无法推定，报部分应用与重复警告）；遮蔽后保留键存在性并按内存下限写入。存量部分应用标记需升级后重新应用一次调优清除。警告分级去重：agent 状态新增 `notices`（知悉）——加载顺序在 FLYX 之前的 sysctl 文件（正常分层）、旧调优/无快照、有快照无持久化配置只作知悉弱化展示；覆盖 FLYX 的文件、运行时漂移、未写入未持久化参数、快照损坏、`/proc/sys/net` 不可写、BBR 未加载、Docker 与 `ip_forward=0` 冲突、hashsize 比例仍为警告。apply 不再重复 legacy 说明、切档未写回与部分应用明细（状态警告/知悉单报）；切档旧档参数无法写回（不可写/无快照无法推定）不再计部分应用，聚合一条说明「已从持久化移除、运行时保持现值」。恢复时无快照且无法推定的键（仅 `nf_conntrack_max` 无 hashsize）保持现值、部分完成并清持久化配置，不再报错永久阻塞。面板透传 `notices`/`skippedKeys`，调优弹窗知悉区与警告分开渲染，部分应用且无漂移时标「已应用 · N 项未持久化」而非「当前配置未完全生效」（漂移仍标未完全生效）。复查修正：应用当次跳过警告保留不可写/算法拒绝原因（状态重读只列键名）；legacy 快照无持久化配置时不再同时报矛盾的知悉；恢复无法推定键时快照保留原因明说（防下次应用误记现值为原值，再次恢复不会写回该键），Docker 转发键恢复提示保留手动关闭指引；面板对未报告 `inConf` 的旧 agent 不合成假值
- 升级提示：存量带 skipped（部分应用）标记的机器（如 RFC）升级面板与 agent 到本版后，重新应用一次调优即可清除标记；仅升级不重新应用，旧标记仍会显示
- 调优 BBR 未加载修复（行为变化）：`tcp_bbr` 模块未加载（可用拥塞控制列表无 `bbr`）时，应用调优不再预跳过 `net.ipv4.tcp_congestion_control`，照常写入触发内核模块 autoload；写入仍被拒绝（模块未编入/autoload 禁用）才走算法键跳过——保留现值、不持久化、部分应用明说，其他键不回滚。`net.core.default_qdisc=fq` 同口径（`sch_fq` 未加载时写入 autoload、失败同走算法键跳过，无独立 fq 警告）。状态 BBR 警告文案改「当前未加载 BBR（可用列表无 bbr），应用调优时将尝试加载，失败则保留现值」；上次应用已跳过拥塞控制键时不再重复报 BBR 警告（跳过警告已含原因），消除双警告

## v4.3.30 (2026-12-29)

- **行为变化**：一键升级全部 agent 时，面板机 agent 须节点地址为回环地址才会被认定并先升（仅连接来源回环不认定，预览会强提示）；带宽测试的 iperf3 3.22.2 二进制（amd64/arm64）+ LICENSE/NOTICE 随 release 资产附带、哈希 pin 在源码中，agent 验 pin 后才执行，勿用重编产物替换。测点后台定时探测仍按各服务器选点/默认集执行（未配置测点或自定义选点为空的服务器不再后台测内置 fallback 池）；「非入口/health 测点不再后台定时测」是 rc 段模型的调度口径，正式版无拓扑段模型、不适用
- 带宽测试（iperf3 托管一次性，路线 B）：服务器详情新增「带宽测试」，选目标/方向（上行/下行）/TCP-UDP/时长 5-30 秒/并行 1-8/双栈自动或仅 IPv4/IPv6（UDP 带宽上限 10 Gbps），发起前流量提醒，状态与结果、历史列表（上下行 Mbps、TCP 重传、UDP 抖动/丢包、参数、发起人）落新表 `iperf_task`，不计入用户/服务器流量额度。iperf3 3.22.2 由官方 ESnet 源码（SHA-256 校验）自建静态 musl amd64/arm64 产物随 release 附带（`scripts/build-iperf3.sh`，BSD-3 LICENSE 随附），产物哈希 pin 在源码中；agent 经 KernelDownload/面板缓存链路把二进制下发到数据目录隔离区、验 pin 后才执行，不碰系统 iperf3、不占 5201、不注册服务。目标机只起一次性 server（随机高端口、单客户端、≤60 秒强杀、agent 死亡随之终止；server 自带 idle 超时 15 秒、最大测试时长与聚合速率上限——UDP 按目标速率×并行收紧、TCP 上限 100 Gbps，agent 侧钳制不可放宽），面板先同步临时防火墙托管端口（只放行源服务器同族 IP，TCP+UDP；白名单超防火墙单规则上限或两端无共同协议族时发起前明确报错，auto 按两端共同协议族选址、server 只绑所选族）再启动、测后任何终态（完成/失败/超时/取消）都回收；目标机防火墙未启用/未确认/accept 策略时 meta 下发未保护状态、界面明示窗口暴露警告且须勾选确认才可发起（后端 create 复查），有待确认防火墙变更时拒绝发起。任务带 runner 心跳：合法长任务（准备/重试/client 超过 10 分钟）不被误判回收，心跳停止才标记失败并回收放行，面板启动时主动回收遗留活跃任务的防火墙放行。仅管理员；同机同时一测（源/目标忙拒绝并指明），可取消；旧 agent 版本预检拦截并提示先升级（须与面板同版或更新），未知命令明确报错。发版须附带 pin 的 iperf3 产物（勿逐版重编，哈希变化会被 agent 拒绝）
- 发版清单（iperf3 资产，阻断项）：每个 release（稳定版与 rc 预发布同口径）必须附带 iperf3 两架构 + LICENSE 三件套资产——`iperf3-3.22.2-linux-amd64`、`iperf3-3.22.2-linux-arm64`、`iperf3-3.22.2-LICENSE`（NOTICE 一并附带），且二进制哈希必须与源码 pin 一致（amd64 `190d932b259dfae22eca39bf5b0d778c010f5beb26498d359c266da3a2bc2393`、arm64 `b6c5723407542fd83606908d8039f187065a649855c58d20ea014e44fd99c97f`，见 `crates/flyx-common/src/iperf.rs`）；上传存档的 pin 原文件，发版前用 `sha256sum -c SHA256SUMS` 复核并确认 release 资产列表齐全。禁止逐版重编替换：缺资产时 agent 下发 URL 直接 404、带宽测试不可用，哈希与 pin 不符时 agent 拒绝执行。`scripts/build-iperf3.sh` 已改可复现构建（固定 `SOURCE_DATE_EPOCH`、`LC_ALL=C`、`ZERO_AR_DATE`、`umask 022`、`-Wdate-time`、`-ffile-prefix-map` 消除 mktemp 随机路径经 `__FILE__` 嵌入、`-s`/`--build-id=none`；构建机连跑两次、含不同调用目录，产物逐字节一致），但新脚本产物哈希（amd64 `300898ee…`、arm64 `952b9604…`）与现 pin 不同——禁止改 pin 迎合重编产物、禁止上传重编二进制；可复现是为将来跟版，升 `IPERF3_VERSION` 时连跑两次验证哈希一致后在同一 commit 更新 pin
- 一键升级全部 agent：服务器页新增入口，顺序逐台升级全部 agent，目标默认与面板同版同通道（改选其他版本会提示不一致风险）。面板机 agent 能唯一识别时先升（须节点地址回环，连接来源回环仅作佐证、单凭来源回环不认定——经 cloudflared/反代接入未配可信代理时远端 agent 来源也会显示回环；仅来源回环时预览强提示未识别且失败不暂停，多个候选不猜测，均在计划预览与批次中标注），其失败/重启确认超时整批暂停，由管理员选择继续其余或中止；其余单台失败不中断整批。参考/固定入口与外部导入节点（无 agent）跳过且不计入进度，离线/已是目标版本跳过并注明原因，目标低于任一 agent 当前版本整批拒绝（无降级路径）。逐台状态（等待/下载/重启确认/已确认新版/失败/跳过/已取消）+ 总进度，终态以重连上报目标版本为准、超时判失败；取消只停未开始、已下发等终态，只重试失败项。批次与逐台结果落库（新表 `agent_upgrade_batch`/`agent_upgrade_batch_item`）并记审计，面板重启后未完成批次诚实标注中断（在途项失败待核对、等待项取消）；仅管理员可操作，批次间互斥且与单节点/选中批量升级/回退互斥（runner 槽与 inflight 同一临界区 claim，批次状态转移为条件 UPDATE 原子翻转）；显式 channel 与 version 须一致（预发布=dev、稳定=stable，未知通道拒绝），留空版本时通道按面板版本标注
- 测点实体化（probe_point）：延迟测试点从 `vite_config.latency_targets` 全局池 JSON + 节点 `latency_targets` 子集/自定义（名字即身份）迁到新表 `probe_point`（id 为身份，名称纯展示；region/provider/country_code 为真实字段，迁移时用旧名称启发式预填；kind 分固定入口 `reference` 与普通测点 `health`；可关联已装 agent 服务器 node_id）。旧池 `enabled` 拆为「默认」（is_default，未单独选点的服务器测默认集）与「启用」（enabled，探测开关）——非默认但被某台服务器选中的测点继续为该服务器探测，存量语义不变。启动迁移在 schema 事务内按 (name,host,port) 去重导入全局池与各节点自定义点、节点选择落 `node_probe_custom`/`node_probe_point`，幂等且有迁移标记（删光测点不会被旧 JSON 复活）；`node_latency_history` 加 `point_id`，存量按名回填仅在首次迁移执行一次（独立标记；同名多测点无法区分的保持 NULL 按名读，之后新建的同名测点不会认领旧历史），新样本双写 point_id+point_name。读写切新表：新增 `/probe-point/list|save`，配置页测点卡加地区/运营商/国旗/类型/关联服务器/启用/默认字段，节点选点弹窗按 id 选择；旧 `latency_targets` 键只读兼容一版（读时由新表合成、写时转换落新表，不再写旧键），备份导出合成旧键并新增 probePoints 段与节点测点选择（选 tunnels 时一并导出该段）、导入危险门控转换；备份同时含 probePoints 段与合成旧键时只应用 probePoints 段（按 id 合并、不删存量测点），避免双重应用造成重复/错位，段内重复 id/三元组去重；删测点或改 kind 时同事务清除隧道 reference 绑定（rc）。保存时按 netsec 策略校验 host（元数据/回环/链路本地等永禁地址段拒绝，私网仍可存、探测仍受节点本地策略门控）

- 第二轮复查修复（4 项 P2 + 3 项 P3）：
  - **iperf 未保护确认不可绕过**：`confirmUnprotected` 落任务行（`iperf_task.confirm_unprotected`，旧库迁移补列）；runner 在准备后同步临时放行前、每次 server 启动前紧邻复查目标机防火墙保护状态，创建后变为未保护且发起时未确认（或出现待确认变更）则启动前失败，不再只记警告继续暴露一次性端口。后台防火墙同步区分已应用/跳过（离线/未启用/未确认/待确认变更/agent 待确认均报跳过原因），Protected 评估下同步跳过视为失败（放行未落地不启动 server），回收同步跳过同样在任务上明示
  - **iperf 合法长任务不再被绝对上限误杀**：活跃任务绝对上限由 25 分钟改为 75 分钟，按各阶段超时总和定界（面板缓存下载 600 秒/文件、两端未知架构最多 4 文件 + 两端 prepare + 防火墙同步 + server 重试 + client ≈ 64 分钟）；心跳停止仍按原界回收，卡死但仍心跳的 runner 仍被绝对上限回收
  - **升级互斥 claim 改 RAII guard**：一键升级批次 runner 槽与单节点/选中批量/回退 inflight claim 均返回 guard，handler future 被丢弃（断连）或 panic 时 drop 释放，不再泄漏互斥状态到面板重启；批次 guard 移交 runner 持有至批次结束
  - **备份导入测点三元组与存量冲突合并**：导入测点与存量（不同 id）同 (name,host,port) 三元组时合并到存量 id（备份字段落存量行），存量既有重复三元组一并合并到最小 id（节点选择/隧道绑定/历史行迁移不丢），合并逐项记入导入报告 `probePointsMerged`；导入后不再留下让配置页保存被重复三元组挡住的双胞胎测点
  - 面板机候选离线/已是目标版本/高于目标版本时，一键升级预览文案如实说明跳过与无暂停门（不再承诺先升它/失败暂停），多候选列表标注离线/已是目标版本；隧道质量 `entryToExitComplete=false` 前端消费：入口→出口延迟标注「分段不完整」、列表状态至多警告，不再把不完整分段聚合当全程实测展示
- 第三轮复查修复（P2-1 + P3-1/P3-4）：
  - **备份导入测点合并后选择/绑定跟随**：测点导入返回 id 重映射表（备份 id 合并到存量 id、存量 twin 合并到 keep id、段内重复三元组落到保留条目；仅实际落地且目标行仍带合并三元组时生效，twin id 被备份条目改作他用时不映射），节点 `latencyPointIds` 选择先映射再校验——合并后选择不再悬空丢失、也不再落到同 id 的无关存量测点；同一合并只在报告中记一次
  - **iperf stale/启动回收文案与实际结果一致**：心跳超时与面板启动回收不再预写「临时防火墙放行已回收」且吞掉回收同步结果；回收同步已应用才记已回收，跳过/失败明示未回收与原因（下次防火墙同步时回收），停止一次性 server 指令未确认同样明示
  - **导入合并报告前端渲染**：配置页备份卡展示导入报告 `probePointsMerged` 合并明细（可关闭），导入完成 toast 带合并计数，不再只有后端报告字段而界面无处可见

## v4.3.29 (2026-12-29)

- 高级配置（advanced extra）sing-box keep-alive 字段第十二轮对齐（P2 两项，保存/渲染拒绝、预检 sync-block，字段形态以 sing-box 官方结构体为准）：`tcp_keep_alive_count` 经核官方 ListenOptions 与 DialerOptions 均无此字段（此前误作 listen 字段放行并加 1.13 门），从 listen 白名单/类型表/版本门移除——普通入站与 WireGuard 写它均保存/渲染拒绝，存量行预检 sync-block，需删除；普通入站 listen 侧 `tcp_keep_alive_interval` 补 1.11 版本门（1.10 及以下节点预检 sync-block 并指明升级到 sing-box 1.11 或删除字段，1.11 起放行），WireGuard dial 侧维持 1.13 门不变
- 高级配置（advanced extra）sing-box WireGuard dial-only 字段版本门第十一轮对齐（P2 一项，预检 sync-block/渲染拒绝）：WG endpoint 的 dial-only 字段 `bind_interface`/`routing_mark`/`reuse_addr`/`connect_timeout`/`inet4_bind_address`/`inet6_bind_address`/`network_strategy`/`network_type`/`fallback_network_type`/`fallback_delay` 并入 1.11 endpoint 版本门——1.10 及以下节点渲染 legacy inbound、严格解码拒绝这些字段，此前无门会同步到旧内核才失败，现在预检 sync-block 并指明升级到 sing-box 1.11 或删除字段，1.11 起放行。已有更高版本门的 WG 字段（`netns`/`domain_resolver` 1.12、`disable_tcp_keep_alive`/`tcp_keep_alive`/`bind_address_no_port`/`tcp_keep_alive_interval` 1.13、`udp_mapping`/`udp_filtering`/`udp_nat_max` 1.14）不受影响、不重复报 1.11 门；legacy inbound 本就带有的共享字段（`tcp_fast_open`/`tcp_multi_path`/`udp_fragment`/`udp_timeout`/`mtu`）不加门，普通入站 `bind_interface`/`routing_mark`/`reuse_addr` 的 1.12 listen 门不变。经核官方结构体，`domain_resolver.remove_client_subnet`（及 `speculative`）是 DNS rule action 字段、不在 `domain_resolver`（DomainResolveOptions）字段表内，继续保存/渲染拒绝、存量行预检 sync-block，需删除
- 高级配置（advanced extra）sing-box WireGuard dialer/版本门第十轮对齐（P2 两项，保存/渲染拒绝、预检 sync-block，字段形态以 sing-box 官方文档为准）：`tcp_keep_alive_count` 是 listen（ListenOptions）字段、WireGuard endpoint 的 DialerOptions 无此字段，从 WG 白名单剔除（WG 写它保存/渲染拒绝、存量行预检 sync-block，需删除；普通入站 listen 形态不变）；WG 补官方 dial 字段 `network_strategy`/`fallback_delay`（字符串）与 `network_type`/`fallback_network_type`（Listable，字符串或字符串数组）放行并查类型。版本门补全/修正——WG `bind_address_no_port` 与 `tcp_keep_alive_interval` 需 sing-box 1.13（interval 的 1.13 门仅 WG dial 侧，listen 侧不门）、WG `udp_mapping`/`udp_filtering`/`udp_nat_max` 需 1.14、`domain_resolver.timeout`/`domain_resolver.disable_optimistic_cache` 需 1.14（socks/http/WireGuard）；`reuse_addr` 对 WG 豁免 1.12 门（dial 侧早于 1.12，与 `bind_interface`/`routing_mark` 同理，普通入站 listen 侧仍需 1.12）。旧版节点预检 sync-block 并指明升级或删除字段
- 高级配置（advanced extra）sing-box 入站字段第九轮对齐（P2 三项，保存/渲染拒绝、预检 sync-block，字段形态以 sing-box option 结构体/官方文档为准）：listen 补 `tcp_keep_alive_count`（非负整数）放行并查类型；WireGuard endpoint 按官方 DialerOptions/UDP NAT 字段放行——`bind_interface`/`routing_mark`/`reuse_addr`/`netns`/`connect_timeout`/`tcp_fast_open`/`tcp_multi_path`/`disable_tcp_keep_alive`/`tcp_keep_alive`/`tcp_keep_alive_interval`/`tcp_keep_alive_count`/`udp_fragment`/`domain_resolver`/`inet4_bind_address`/`inet6_bind_address`/`bind_address_no_port`/`udp_timeout`/`udp_mapping`/`udp_filtering`/`udp_nat_max`（第八轮误拒的共享键对 WG 不再拒绝），`detour` 仍为面板管理 protected 不可经 extra 覆盖；`domain_resolver` 嵌套表按官方形态修正为 `server`/`timeout`/`strategy`/`disable_cache`/`disable_optimistic_cache`/`rewrite_ttl`/`client_subnet`，删去非 resolver 字段 `server_port`/`detour`/`disable_expire`（存量带此三键的行预检 sync-block、保存/渲染拒绝，需删除）。extra 字段版本门补全——`reuse_addr`/`netns`/`domain_resolver` 需 sing-box 1.12，`disable_tcp_keep_alive`/`tcp_keep_alive`/`tcp_keep_alive_count`/`tls.client_authentication` 需 1.13，Hysteria2/TUIC QUIC 七字段与 Hysteria2 `obfs.min_packet_size`/`max_packet_size` 需 1.14；`tls.client_certificate_sha256` 经核实不在 1.13/1.14 TLS 字段表内（1.13 只有公钥形态 `client_certificate_public_key_sha256`）、现行文档为 1.15 字段，版本门由 1.13 修正为 1.15。旧版节点预检 sync-block 并指明升级或删除字段
- 防火墙 + 调优第九轮复查修复（2 项 P2）：
  - **轮换节点 secret 同步清除 retained nft 状态**：`node_rotate_secret` 提交并 evict 旧会话后调用 `forget_node_nft_state(id, true)`，与切 external、导入覆盖、删除同口径清四表（同步失败/构建警告/已下发 generation/resync 尝试）及 DB `nft_error` 与绑定行；此前轮换后重连的 agent 会继承旧会话的保留错误、计数样本因旧 generation 被丢、resync 预算已被耗尽
  - **forget 与在途同步/遥测回写串行化（身份 epoch）**：新增 per-node 身份门，`forget_node_nft_state` 与所有 retained 状态回写（同步成功/失败记录、遥测 ingest、nftables 测试/清理写错误、配额 block 标记）在门内串行；同步开始捕获节点模式+secret，记录失败/成功（generation、绑定、`nft_error`、resync 尝试预留）前在门内复核身份未变，身份已结束（轮换/切 external/导入覆盖/删除复用）则丢弃回写且不误清新身份已记录的状态，构建警告记录时发现身份已变直接取消下发；缺失节点与 external 同为 no-op，清四表及 DB `nft_error`/绑定，不再保留离线失败给复用该 id 的新节点；遥测 ingest 校验会话 secret 与当前行一致且非 external，旧会话排队遥测不再回写 `nft_error`、不再重新采纳旧 generation、不按新身份计费
- 高级配置（advanced extra）sing-box 入站字段第八轮对齐（P2 四项，保存/渲染拒绝、预检 sync-block，字段形态以 sing-box option 结构体/官方文档为准）：白名单/嵌套表剔除入站不存在字段——Naive `quic`、共享 listen 的 `listen_interface`、Trojan `fallback_delay`、Shadowsocks `udp_over_tcp`、multiplex 的 `protocol`/`max_connections`/`min_streams`/`max_streams`、`tls.utls`、`tls.ech.config`/`config_path`/`query_server_name`、WireGuard `auto_route`/`strict_route`/`stack`/`endpoint_independent_nat` 均为出站/客户端/TUN 字段，写入 extra 保存即拒绝；WireGuard 按 endpoint 形态，`local_address` 与共享 listen 键对它无效同样拒绝。官方入站字段放行并查类型——Hysteria2/TUIC QUIC 七字段（`initial_packet_size`/`disable_path_mtu_discovery`/`idle_timeout`/`keep_alive_period`/`stream_receive_window`/`connection_receive_window`/`max_concurrent_streams`）、Hysteria2 `brutal_debug`、listen 的 `disable_tcp_keep_alive`/`tcp_keep_alive`/`tcp_keep_alive_interval`、`tls.client_certificate_public_key_sha256`（及同族 `client_certificate_sha256`）、`tls.ech.key`/`key_path`、SOCKS/HTTP `domain_resolver`（标签字符串或对象）、HTTP `set_system_proxy`、WireGuard endpoint `system`/`name`/`workers`；`tls.acme.provider`/`profile` 入嵌套表并查类型（`tls.acme` 子树仍为面板管理 protected，不可经 extra 覆盖，1.14 已迁 certificate_provider）；Hysteria `realm`（含 token 凭据与 NAT 穿透路由语义）与 Shadowsocks `destinations`（SIP022 中继目标表）/`managed`（SSM 用户管理语义）面板未建模，写入 extra 明确拒绝并说明原因，不再静默合并。形态放宽——`routing_mark` 许整数或十六进制字符串（如 `"0x1234"`，uint32 范围）、`tls.client_certificate_path` 许字符串或字符串数组。extra 字段版本门——`bbr_profile`/gecko（含 extra `obfs.type=gecko`）/`tls.handshake_timeout` 需 sing-box 1.14，`tls.client_certificate*`/`curve_preferences`/`kernel_tx`/`kernel_rx` 需 1.13，`bind_interface`/`routing_mark` 需 1.12（WireGuard endpoint 字段需 1.11），旧版节点预检 sync-block 并指明升级或删除字段。存量带上述不存在/未建模字段的行需删除后才能保存/同步
- 防火墙 + 调优第八轮复查修复（1 项 P2）：**retained nft 状态随节点身份结束而清除**：面板侧保留的 nft 同步失败、构建警告、已下发 generation 与后台 resync 尝试次数此前只进不出，节点删除后 id 被备份导入复用时会继承旧 agent 的保留错误（下次 ingest 重新合并进 `nft_error`）、新 agent 计数样本因 generation 不匹配被丢、resync 预算已被旧节点耗尽；切 external 与导入覆盖 secret/模式后同样残留。新增 `forget_node_nft_state` 四表全清（可选同事务清 DB `nft_error` 与绑定行，DB 清理失败保留内存状态并报错），在节点删除成功（单删/批量，行与绑定已删只清内存）、`node_update` 切 external、备份导入覆盖 secret/模式提交成功后（与 evict 同门，预览回滚不清）调用
- 高级配置（advanced extra）已知字段类型/深层检查第七轮补全（P2 三项，保存/渲染拒绝、预检 sync-block，合法专家形态不误伤，字段形态以 Xray 官方文档为准）：sockopt 表修正——`tcpFastOpen` 许布尔或有符号整数（负数强制禁用）、`tcpKeepAliveIdle`/`tcpKeepAliveInterval` 许负数（负数禁用默认 keepalive），顶层 sockopt、`tlsSettings.echSockopt`、`downloadSettings` 内与 finalmask `tlsConfig` 内同口径，浮点/字符串仍拒绝；拥塞算法标准名改官方 `tcpcongestion`（旧拼写 `tcpCongestion` 按大小写变体阻断并指明标准名，存量行需改名）；深层元素补检——`tlsSettings.certificates` 按 CertificateObject 数组元素检查（`certificateFile`/`keyFile`/`usage` 字符串、`ocspStapling` 非负整数、`oneTimeLoading`/`buildChain` 布尔、`certificate`/`key` 字符串数组，元素非对象与大小写/fold 变体阻断、未知键仍为提示，download/tlsConfig 内部与顶层同口径），finalmask header-custom/noise 的 `packet` 须为字节数组（0-255 整数）或字符串；官方字段入表——`realitySettings.target`（dest 别名）列为 protected 不得经高级配置覆盖面板渲染值（download 内为已知字符串字段并查类型/变体），补 `tlsSettings.curvePreferences`（字符串数组）/`useSystemCA`（布尔）/`echServerKeys`（字符串）、REALITY 客户端字段 `serverName`/`fingerprint`/`password`/`shortId`/`mldsa65Verify`（字符串）与 `limitFallbackUpload`/`limitFallbackDownload` 内部 `afterBytes`/`bytesPerSec`/`burstBytesPerSec`（非负整数）、`kcpSettings.cwndMultiplier`/`maxSendingWindow`（非负整数）。存量带上述形态的行需删除或修正后才能保存/同步
- 防火墙 + 调优第七轮复查修复（3 项 P2）：
  - **备份导入 upsert 失败不再误清待卸载 tombstone**：节点导入的 upsert 与 tombstone 清除改为同一导入事务内的单节点 savepoint、upsert 成功后才清除；导入 secret 撞另一活节点等 upsert 失败只回滚该节点、tombstone 保持 armed（节点未复活，待卸载仍欠），清除失败同样回滚该节点 upsert，同批其他节点不受影响（此前先清 tombstone，upsert 失败时清除仍随整批导入提交）
  - **nftables 测试不再清掉同步失败**：`test_node_nftables` 写 `nft_error` 改走与遥测 ingest 相同的合并口径，测试通过不再清掉面板侧保留的同步失败/构建警告，测试失败信息与它们合并而非覆盖
  - **清理/external 不再留残余 nft 错误状态**：`clear_node_nftables` 成功与 external 节点 no-op（同步及清理）统一清除面板侧保留的同步失败与构建警告并写 DB `nft_error`（清理同时删绑定行，同一事务；DB 写失败保留内存状态待下次合并）；此前成功清理后旧错误仍挂在节点页、external 节点切换前的错误永不清
- 高级配置（advanced extra）已知字段类型/深层检查第六轮补全（P2 三项，保存/渲染拒绝、预检 sync-block，合法专家形态不误伤）：类型表矛盾/过窄修正——Xray `xhttpSettings.xPaddingObfsMode` 删除与布尔条目矛盾的字符串条目（此前任何取值都拒绝，扁平形态与 `extra` 内同为布尔）、sing-box `network` 与 `tls.alpn` 按 Listable[string] 许字符串或字符串数组（元素非字符串仍拒绝；Xray `tlsSettings.alpn` 数组形态不变）；深层子块内部补检——`downloadSettings`（扁平、`xhttpSettings.extra` 内、以及递归嵌套的 `xhttpSettings.extra.downloadSettings`）的 wsSettings/tlsSettings/sockopt/xmux/finalmask 等子块内部按既有表递归检查类型/大小写变体/整数性（含 echSockopt/happyEyeballs/customSockopt、header 值、finalmask 元素与 quicParams），finalmask `realm.tlsConfig` 与 xdns `resolvers[].tlsConfig` 按 tlsSettings 表、`quicConfig` 按 quicParams 表检查，未知键仍为预检提示；Go JSON Unicode fold 绕过封堵——protected/已知字段比较做 SimpleFold 折叠（`ſ`→s、`K`→k，对 ASCII 标准字段名即完整等价类），`ſettings.clientſ`、`networK`、`wsSettings.hoſt` 等 fold 变体与大小写变体同口径阻断并指明标准字段，Xray notice-only 子块内同样阻断，非 fold 的 Unicode 近似拼写仍为未知键提示。存量带上述形态的行需删除或修正后才能保存/同步
- 防火墙 + 调优第六轮复查修复（3 项 P2）：
  - **备份导入复用节点 id 不再留潜伏 tombstone**：导入 `id > 0` 的节点时在同一事务按 `node_id` 清除待卸载 tombstone（此前只按导入/被覆盖 secret 的 `key_id` 清除，删除节点以不同 secret 复活时无活行匹配旧 secret，tombstone 仍挂在复用的 id 下 armed）
  - **面板侧 nft 同步失败不再被遥测覆盖**：计划构建、序列化、传输、agent 返回失败与绑定落库失败保留在面板侧并在计数 ingest 时与构建警告、agent collect 错误合并写入 `nft_error`（含 collect 不可用分支）；旧计划的干净遥测不再清掉同步失败，仅同步成功（agent 确认且落库）才清除
  - **备份导入覆盖 secret/模式后吊销旧会话**：导入提交后，对被覆盖 secret 或 `forward_mode` 的节点执行 `evict_node`（含 `id <= 0` 按 secret 冲突更新的行；同 secret 同模式不吊销）；预览回滚不吊销，与轮换 secret/切换外部入口同口径
- 高级配置（advanced extra）已知字段类型/深层检查第五轮补全（P2 四项，保存/渲染拒绝、预检 sync-block，合法专家形态不误伤）：类型表错检/漏检修正——sing-box HTTPUpgrade `transport.host` 只许字符串（数组拒绝，HTTP transport 的字符串/字符串数组形态保留）、Xray VLESS `settings.testseed` 须为非负整数数组（`[]uint32`）、入站不存在的 `settings.testpre` 移出已知表并拒绝；深层对象补检——`xhttpSettings.extra` 按 SplitHTTPConfig 子表检查（含 `xmux` 各字段类型与大小写变体阻断、`noSSEHeader` 布尔入表、`downloadSettings` 按下游 StreamConfig 子表检查，扁平形态同口径）、`finalmask.quicParams` 子表（含 `udpHop.ports`/`interval`）与 finalmask 元素 `settings` 按 mask type 已知字段检查（fragment `packets`/`lengths`/`delays`/`maxSplit`、header-custom/noise/xdns 等嵌套条目、大小写变体阻断，未知键/未知 mask type 仍为预检提示）；数字字段整数性——已知整数字段拒绝浮点、无符号字段拒绝负数（`up_mbps`/`routing_mark`/`maxEarlyData`/`userLevel`/`xPaddingBytes`/`tcpFastOpen` 等全表同口径，`scStreamUpServerSecs: -1` 与 xmux `hKeepAlivePeriod` 负数禁用等合法有符号形态保留，`uplinkChunkSize` 范围字符串形态补认）；protected 补全——sing-box Hysteria2 `obfs.password`、`tls.reality.short_id`、`tls.reality.enabled` 与 Xray `realitySettings.shortIds`/`dest`/`serverNames` 不得经高级配置覆盖面板渲染值（大小写变体同样拒绝并指明标准字段）。存量带上述字段/形态的行需删除或修正后才能保存/同步
- 防火墙 + 调优第五轮复查修复（3 项 P2）：
  - **待卸载 tombstone 不再潜伏误卸载**：备份导入 upsert 复活/覆盖节点、轮换节点 secret、切换为外部入口时，按旧 `key_id` 在同一事务清除待卸载 tombstone（此前 tombstone 在活节点匹配期间潜伏，匹配消失后会在保留的 agent 下次重连时误下发卸载）；专用待卸载会话在下发 `UninstallAgent` 前复核 tombstone 仍存在且无活节点匹配该 secret，复核不通过或数据库不可用时不下发（fail-closed，下次重连重试）
  - **删除不存在的节点不再静默取消待卸载**：单删/批量删除未勾选卸载且节点行不存在时报错/计入 `failed`，不触碰其 pending-uninstall tombstone（此前报成功并顺带清除，承诺的自动卸载被无声取消）；只有删除存在的行且未勾选卸载才清除残留 tombstone
  - **nft 转发同步失败统一写 `nft_error`**：计划构建、序列化、传输（离线/发送失败/超时）失败与 agent 返回失败同口径写入节点 `nft_error` 并标记绑定行错误（此前传输失败只标记绑定行、计划/序列化失败只进日志，节点页仍显示旧成功状态）；记录错误或取数据库连接失败不再跳过后台 resync 调度
- 高级配置（advanced extra）已知字段类型/深层检查第四轮补全（P2 一项，保存/渲染拒绝、预检 sync-block，合法专家形态不误伤）：sing-box `transport.host` 非字符串/字符串数组、Xray `tlsSettings.verifyPeerCertByName` 非字符串拒绝；`echSockopt` 按 sockopt 全字段类型检查并补 `happyEyeballs` 子表（含大小写变体阻断，`interleave` 为数字计数、`tcpFastOpen` 布尔或数字均合法，plain sockopt 同口径修正）；补 TCP header `request`/`response` 子表（version/method/status/reason 字符串、request.path 与 headers 值为字符串或字符串数组）与 KCP/QUIC `header.type`/`domain` 字符串检查；XHTTP 范围字段 `xPaddingBytes`/`scMaxEachPostBytes`/`scMinPostsIntervalMs`/`scStreamUpServerSecs` 非数字/字符串拒绝；数组元素对象深检：`finalmask.tcp`/`udp` 元素须为 `{type, settings}` 对象、`sockopt`/`echSockopt.customSockopt` 元素字段（system/network/type/level/opt/value）须为字符串，元素内大小写变体（如 `Type`/`Level`）阻断、真正未知键仍为预检提示；sing-box `tls.certificate_provider` 列为 protected，字符串形态不得覆盖面板渲染的 ACME provider tag、非字符串形态同样拒绝。存量带上述字段的行需删除或修正后才能保存/同步
- 防火墙 + 调优第四轮复查修复（2 项 P2）：
  - **离线/失败卸载不再假承诺（pending-uninstall tombstone）**：单删/批量删除勾选卸载但 agent 离线或卸载 RPC 失败时，与删行同一事务记录待卸载 tombstone（节点密钥经主密钥加密存储，不落明文）；agent 下次连接面板时凭 tombstone 鉴权、走专用会话只下发 `UninstallAgent`（不触发上线同步/遥测处理），成功清除 tombstone 并记审计，失败保留并记录原因、至少间隔 30 秒在下次重连重试。此前删行后密钥丢失、重连 403，承诺的自动卸载永不发生。无法安排待卸载（节点不存在/密钥为空/加密失败）时保留服务器记录并报错，不再删行误报 pending；批量删除的外部入口（无 agent）不再计入 pending；未勾选卸载的删除结果如实报 `none`（此前误报 `done`，前端会提示 agent 正在卸载），且会清除同节点的残留 tombstone，保留的 agent 不会被旧决定误卸载。前端文案同步（pending 不再只说离线）
  - **后台同步传输失败写 `last_error`**：已确认防火墙的后台免确认同步在传输失败（离线/发送失败/超时/中断）、渲染/序列化失败、计划构建失败时，与 agent 返回失败同口径写入 `last_error`，并合并来源警告与保留提示（引用来源变更/采纳 agent 配置）；此前这些错误只进日志，`last_error` 停留在旧成功状态，防火墙静默停止同步无从察觉
- 入站/链式审计第三轮复查修复（P2 五项）：
  - 证书 pin 别名编辑面补全：前端表单认全整证书 pin 的 12 种拼写，后端编辑合并的 modeled 表补全整证书 + SPKI 全部别名，编辑时别名归一到 canonical 键（等值多拼写折叠、冲突保留待校验报错、清除不残留任何拼写）；SPKI 无表单字段，编辑未提交时保留存量并归一，显式清除才删除。此前以 `cert_fingerprint`/`tls-cert-sha256` 等拼写存储的 pin 表单看不见、清不掉，改 canonical 后还会与残留别名冲突
  - 包装层 `enabled`/`enable` 冲突（ECH/restls/jls/trojan ss-opts）链式与订阅同口径显式拒绝/跳过：此前订阅按 `enabled` 优先、链式任一 `false` 即当禁用，`enabled:true`+`enable:false` 的节点订阅带包装层、链式却静默剥层直连；导入时冲突双键保留待检，不再折叠成一侧
  - 高级配置（advanced extra）已知字段类型/深层闭环：sing-box Hysteria2 `up_mbps` 字符串、`tls.alpn` 非字符串数组、`transport.headers` 非字符串（或字符串数组）值、`tls.acme.external_account` 未知键/类型错误、Xray `settings.userLevel`/`streamSettings.sockopt.mark` 字符串等已知字段类型错误保存/渲染拒绝、预检 sync-block；补 `tls.acme.external_account`、KCP/QUIC/DS/finalmask/TCP header/echSockopt/happyEyeballs 等父级子表，未知子键不再漏检
  - Xray 高级配置大小写变体阻断：适用子块内已知字段的大小写变体（如 `wsSettings.Path`、`grpcSettings.ServiceName`、`realitySettings.Dest`/`ServerNames`/`ShortIds`）保存/渲染拒绝并指明标准键名（Go JSON 解码大小写不敏感，变体会被内核实际应用而与精确键检查分叉），不再只是预检提示；真正未知键仍为提示
  - 别名表统一来源防漂移：SNI `server-name`/`tls-host` 与 `server-names`/`server_names`、ShadowTLS `shadowTlsPass`/`shadow-tls-pass`/`shadowTlsSni`/`handshakeHost`（含 `shadow-tls-sni`/`handshake-host`）渲染与订阅共用同一别名表，TUIC `quicCongestionControl`（含 `congestionController`）订阅认全；前端表单与后端编辑合并表同步补齐，存量以这些拼写存储的行不再渲染为空/被重新生成凭据/订阅回落默认值
- 防火墙 + 调优第三轮复查修复（5 项 P2）：
  - **来源部分解析为空不再静默**：规则/本机转发引用了无可用 IP 的来源节点、但字面来源/其他引用节点使规则仍渲染时（drop 为部分 fail-open），预览、应用、确认、后台同步统一告警（此前仅预览）；应用/确认响应带 `warnings` 并在防火墙弹窗明示，后台同步写入 `last_error`。后台同步成功（及确认）不再清掉「引用来源节点已变更，确认后自动重同步」与采纳 agent 配置的提示，而是与新警告合并保留到下一次手动应用
  - **周期对账覆盖全部 nft 表**：agent 每 60 秒对账从仅宿主防火墙扩展到转发（`flyx`）、配额（`flyx_quota`）与内核（`flyx_kernel`）表，面板断连也执行——外部 flush 后自动恢复期望规则、无期望计划的残留表自动删除，不再等面板重连采集计数才自愈
  - **`mierus` 别名托管放行**：协议别名 `mierus` 入站的 `portRange` 与 `mieru` 同口径自动放行（此前只认 `mieru`，drop 策略下范围端口被误拦）
  - **面板卸载透传调优 partial**：节点单删/批量删除带卸载时，agent 调优恢复为部分恢复（`partial`）会在响应 `warnings`（批量另带 `tunePartial` 计数、单删带 `tunePartial` 标志）中明示并在删除提示中展示，不再只报卸载成功；清理失败同样进入 `warnings` 明示
  - **调优/回滚参数解析失败报错**：agent 的 `TuneApply` 与 `FirewallRollback` 载荷格式错误时返回参数错误，不再降级为默认请求（空 profile 调优冒充成功 / 无令牌回滚待确认变更）
- 入站/链式审计修复（P2 四项，保存/渲染/预检同口径拒绝，不再静默不生效）：
  - `acceptProxyProtocol` 在 Xray WireGuard 入站保存、渲染、预检一律拒绝（Xray WireGuard 无 streamSettings，该选项此前存了不生效）；表单开关按内核×协议禁用，切换内核/协议/模板时自动关闭并提示。存量 xray+wireguard 带该选项的行需关闭后才能保存/同步
  - 高级配置（advanced extra）嵌套层闭环：sing-box 嵌套未知/类型错误字段、与当前 transport 不符的 transport 字段、`security=none` 入站的 extra `tls` 块（如 HTTP 入站）保存/渲染拒绝（严格解码本会拒绝整个配置），预检改为 sync-block；Xray 拒绝 `settings`/`streamSettings` 父级未知键（含已知键用错协议）与不适用于当前 transport/security 的 streamSettings 子块（如 TCP 入站的 `wsSettings`、`security=none` 的 `tlsSettings`），已知字段类型错误同样拒绝；适用子块内更深层的未知键仍为预检提示不阻断，嵌套表已有合法专家字段不受影响。`udp=false` 也不能再经 extra `settings.network`/`settings.udp` 重开。存量带上述字段的行需删除后才能保存/同步
  - 链式整证书 pin 别名表与订阅统一为同一来源（12 种拼写，含 `cert_fingerprint`/`certificate-fingerprint`/`server-cert-fingerprint`/`serverCertFingerprint`/`tls-cert-sha256`/`pin-sha256`）：此前链式与保存校验只认 6 种，以其他拼写存储的 pin 订阅生效、链式却静默丢弃；现在别名冲突/坏 pin 在保存与链式都显式报错
  - 链式目标包装层别名补齐与订阅同口径：`ech_opts`、restls/jls 的 `*Opts`/`*-opts`/`*_opts`、trojan `ss_opts` 此前链式漏检会静默丢弃包装层直连，现一律拒绝；空包装对象（如 `ech: {}`）同样拒绝，显式 `enabled/enable=false` 仍可链式
- 防火墙 + 调优复查修复（3 P1 + 10 P2，上批审计修复的同面复查）：
  - **清理失败不再吞**：转发/配额/内核 nft 表清理区分「表不存在」与权限失败，后者上报且保留 desired/applied 状态（解封同理）；内核 stop/remove 与禁用方向的 nft 同步失败透传报错，remove 失败保留内核目录与条目可重试；启动时无启用内核会 aggregate 对账删除残留 `flyx_kernel` 且不被自愈复活
  - **卸载漏面补齐**：`uninstall-agent.sh` 删除全部 FLYX nft 表（含 `flyx_fw`），已存在的表删不掉/无法确认时非零退出；面板 `UninstallAgent` 先恢复调优并清空 `99-flyx-tune.conf`，恢复失败中止卸载；节点删除清理 nft 失败在响应中明示（`nftClearError`/`clearFailed`），卸载被 agent 拒绝不再误报成功
  - **自愈 healthy 加强 + 周期对账**：healthy 核对关键 chain 齐全、规则数覆盖渲染脚本与 input/forward policy，不再只看 chain 存在；残留表（含仅 forward drop 残留、配额残留、内核残留）周期删除；agent 每 60 秒周期对账宿主防火墙（面板断连也执行），转发 collect 同步复检
  - **后台免确认门控收紧（行为变化）**：仅当 agent 已确认启用、表生效且配置与面板一致时才免确认后台同步；后台同步不再携带 SSH 锁定豁免，drop 策略未放行 SSH（含 SSH accept 来源解析为空）时暂停并明示，需手动应用确认一次；agent 已确认新配置而面板为旧配置时面板采纳 agent 配置，不再后台推回旧配置
  - **收紧清存量连接**：新增 drop、删除 accept/托管端口/本地转发入口时清理匹配的已建立 conntrack；policy accept→drop、Docker 模式收紧、关闭转发自动放行、移除信任网卡等无法逐流清理的收紧明示告警（存量连接可能持续到超时）
  - **接管外部防火墙校验**：接管前核查 `flyx_fw` healthy（不健康先重应用），事后校验 ufw/firewalld 真停（链/表/systemd/配置），失败重应用 `flyx_fw` 并报接管未完成
  - **托管端口口径对齐 render（行为变化）**：VLESS/VMess/Trojan/Snell 按 render 放行 TCP+UDP 且认 `udp=0/no/off` 等布尔拼写，Naive 认 `quic=1/yes`，mixed 只放行 TCP，未知协议/非法 Mieru transport 不自动放行；Mieru `settings.listen` override 生效（回环不放行、具体公网 IP 放行、冲突/非法 fail-closed）；跳跃拼写认 extra 字符串/双重编码 JSON、hop 分居 transport/extra，字符串数字与冲突 fail-closed，空别名按 render 语义处理
  - **来源解析失败明示**：来源节点解析为空时预览/应用/确认/后台同步均告警，drop 规则明确标注 fail-open；引用节点变更的待确认候选也会被扫到并标注、确认后立即按最新 IP 重同步
  - **警告不过期**：forward-drop 与 ip_forward/IPv6 forwarding 警告在 collect 时周期复检，DNS refresh 不再误清仍成立的 ip_forward 警告
  - **调优恢复全键集（行为变化）**：恢复按当前 conf ∪ 快照全键集逐键写回，切档/跳过/手动删 conf 的键运行时值也恢复；快照仅在完整恢复后删除（Docker 守卫跳过/失败保留供重试），卸载脚本同口径；半套 apply 状态为 `applied=false`/`partial` 并持久明示跳过键，恢复用推定默认/未知键时 `partial=true` 如实标注

- 系统调优审计修复（P1+P2）：
  - **恢复原配置不再假恢复**：首次应用前把全部受管 sysctl 原值快照到 Agent 数据目录 `tune-snapshot.conf`，恢复时逐键写回快照；无快照的旧调优写入内核默认推定值并明说（不冒充原值）；任一键写回失败即报错且保留持久化配置与快照以便重试（此前只清空配置文件、吞掉 `sysctl --system` 错误并无条件报成功，运行时调优值其实还在）
  - **状态逐键核对**：调优状态改为持久化配置期望值与运行时逐键比对得出已应用/部分生效/已偏离，`supported` 由 `/proc/sys/net` 实际可写探测 + BBR 可用性得出；警告扫描全部 sysctl.d 目录与 `/etc/sysctl.conf`，逐文件列出会被覆盖或重启后反覆盖 FLYX 的受管键
  - **容器半套生效明示**：应用前逐键预检可写性，不可写键跳过并逐项列明且不写入持久化配置；写入中途失败回滚本次已写键；持久化写入失败同样回滚运行时；去掉冗余的 `sysctl -p`（运行时已直写）；切档独有键写回快照/默认，不再残留调优值
  - **转发所有权统一**：纯落地档不再写 `ip_forward=0`（保持现值并明示，Docker/nft 转发不再被打断）；中转档同时持久化 IPv6 转发（`accept_ra=2` 保 SLAAC）；恢复/卸载时检测到 Docker 不把转发键写回 0 并明说。注：`nft_forward` 运行时开启转发的逻辑在另一面，未改动
  - **conntrack 按内存占比定档**：`nf_conntrack_max` 下限改为与 RAM 挂钩（约 1/16 内存预算，小内存档下调），内存探测取宿主机与 cgroup v2/v1 上限的较小值；`hashsize` 能写则提升、不能写且比例过高时在状态中警告
  - **卸载回滚运行时**：`uninstall-agent.sh` 两种模式都按快照逐键恢复运行时参数并删除调优持久化配置（此前保留数据模式重启后仍会重新加载调优）；保留数据模式明示快照随数据目录保留，恢复失败逐项报告并以非零退出
  - 顺带：宿主机高于上限的现值不再被重置回下限；自定义参数校验收紧（`tcp_fastopen` ≤ 3、qdisc 白名单）；调优弹窗注明 sysctl 整机全局生效
- 防火墙审计 P1+P2 修复（宿主防火墙 `flyx_fw`、内核 nft 防护、转发 nft）：
  - 确认重试不再误判：agent 已确认配置必须与面板待确认候选一致（忽略 resolved sources）才算确认成功，不一致时报错并清除待确认状态；应用响应丢失后的令牌恢复同样核对候选
  - 待确认候选在 agent 重启后不再残留生效：启动时无已确认启用计划则删除残留 `flyx_fw` 表；确认前核查候选表仍在（被外部清除则重新应用，失败不确认）
  - 内核 nft 同步失败在停内核/撤防护方向不再降级为成功：旧表含防护（白名单/限速/跳跃/出口守卫/stats 守卫）或本次移除防护时失败必须上报；卸载时任一 nft/防火墙表清理失败中止卸载并报错，`FirewallManager::clear` 先删表成功才清状态
  - Mieru 大 `portRange` 不再绕过白名单/限速：面板下发单条区间 `KernelPort`（`tcp@起始-结束`），agent 以一条区间规则覆盖全范围（白名单/限速/计数/出口环回例外）；范围非法或不含入站端口时同步明说报错，旧 agent 拒绝区间形式 fail-closed（需升级 agent）；Mieru 多端口限速改为 per-inbound 共享命名 limit 对象
  - Docker/UFW 等外部 forward 链 policy drop 不再只打日志：写入同步警告面（collect error / 面板 nft_error）；`ip_forward`/IPv6 forwarding 开启失败同样上报
  - 超时自动回滚失败自动重试且不先清除待确认状态；接管外部防火墙后重新应用 `flyx_fw` 失败报失败（不再报接管成功）
  - 托管端口自动放行收紧：仅启用内核 + 非回环 listen 的入站/mux 才放行；跳跃范围认 `portHopping`/`ports`/`mport`/`hopFrom`/`hopTo` 全部拼写且与渲染同口径校验（冲突/非法 fail-closed 不放行范围），Mieru 范围同口径校验上限与含主端口；Mieru 未设 transport 时按渲染口径只放行 TCP
  - 新增 drop 规则时清理匹配的存量 conntrack 连接（已建立连接不再绕过新 drop），清理不完全时在防火墙状态明示
  - 外部 flush 自愈对账：宿主防火墙探针、转发计数采集、内核计数采集发现表缺失/被 flush 空时自动恢复已确认/期望规则；探针 `confirmed` 必须表实际生效，内核 nft 签名跳过前核查表存在且非空
  - 节点删除（单删/批量）后回收引用该节点的防火墙同步，其 IP 不再被放行
  - 主机防火墙限流改为命名 limit 对象共享桶：同一规则的 IPv4/IPv6、TCP/UDP、input 与 Docker strict 镜像共用一个令牌桶，不再按行倍增有效速率；超限新连接直接 drop（不再落到后续规则可能被重新放行）
  - 能力探针报权限不足：`nft -v` 可用但无 CAP_NET_ADMIN 读不了表时探针明示 `nft_permission_ok=false` 并给出原因
  - 后台免确认同步门控：agent 无已确认状态（重装/状态丢失）时暂停 drop 策略的免确认后台同步并明示，需在防火墙页手动应用并确认一次；旧 agent 不上报该字段时保持原行为
- 入站协议参数审计修复（保存/渲染/预检同口径拒绝，不再静默忽略或降级）：
  - 本地 Shadowsocks 入站带 SIP003 `plugin`/`pluginRaw`/`obfs`/`pluginOpts`（非 ShadowTLS，或 ShadowTLS 形态但 `security` 不是 `shadowtls`）时保存、渲染、预检一律拒绝并说明原因，与链式目标同口径；此前本地渲染静默忽略插件层以裸 SS 下发，而订阅下发插件形态，两边对不上。存量此类行需清空插件字段或改 `security=shadowtls`（sing-box）后才能保存/同步
  - `security=tls` 且 `certMode` 为空、无 `certFile`/`keyFile` 时保存/预检拒绝（此前渲染出无证书的 TLS 入站）；空 `certMode` 带成对证书的存量行视为 file 模式，保存/同步时自动规范化为 `certMode=file`，编辑表单同样按 file 打开，不再把证书对丢掉
  - Hysteria2/TUIC/AnyTLS 自签证书 SNI 留空时，表单保存显式存入承诺的默认 `www.bing.com`（此前占位文案承诺默认、后端却必填拒绝）；file/ACME 模式仍须填证书对应域名，前端先行拦截并说明
  - 表单死凭据：VLESS/VMess/TUIC 的 UUID 与 Trojan/Hysteria2/TUIC/AnyTLS/Socks/HTTP 的用户名/密码在本地入站不生效（实际凭据来自订阅），表单隐藏输入并标注「本地入站不生效，实际凭据见订阅」，后端也不再为这些协议生成死凭据存入 settings；存量/导入已存的值原样保留不改写。Shadowsocks serverPSK 与 Snell PSK 为真实共享凭据，不受影响
  - `acceptProxyProtocol` 在非 Xray 内核保存/预检拒绝（此前只在 Xray 渲染生效、其他内核存了不生效）；存量非 Xray 行需关闭该选项或改用 Xray
  - 高级配置（advanced extra）顶层字段按内核×协议白名单校验，保存/渲染/预检同口径拒绝白名单外字段（此前未知字段只打日志、预检仅提示或报启动失败，保存却能过）；ShadowTLS 包装层字段（`strict_mode`/`wildcard_sni`/`handshake_for_server_name`/`version`/`handshake`）填在高级配置里会明确拒绝并指向 `security` 建模字段，因为高级配置只合并进内层 Shadowsocks、落不到包装层。存量带白名单外字段的行需删除该字段后才能保存/同步
  - 目录新增 HTTPUpgrade 传输（VLESS/VMess，Xray 与 sing-box，TLS/无加密）：渲染、链式客户端、订阅/分享全链已支持，此前目录缺失选不到；Trojan HTTPUpgrade 与 VMess/Trojan XHTTP、http/quic 传输因订阅无法表达仍明确不支持，导入/存量行保存时错误会点名具体 transport
  - ShadowTLS 建模 `strict_mode`/`wildcard_sni`/`handshake_for_server_name` 进 `security`（`shadowTlsStrictMode`/`shadowTlsWildcardSni`/`shadowTlsHandshakeForServerName`，表单可填，snake_case 等别名可读并规范化）：`strict_mode`/`wildcard_sni` 仅 v3，`wildcard_sni` 另需 sing-box ≥ 1.12（预检与渲染同口径拦截），`handshake_for_server_name` 支持 v2/v3 按 SNI 分发握手目标，渲染落到 ShadowTLS 包装层
  - 顺带：监听地址保存期校验（域名/host:port 当场拒绝，不再等内核启动失败）；直接 SNI 验形（scheme/端口/路径/通配符/下划线等拒绝）；删除目录里不存在的 Snell + ShadowTLS 死预设并在 Snell 预设说明无 ShadowTLS 包装
- 修复证书 pin 语义混同：`certFingerprint` 只表示整证书 SHA-256，新增 `certPublicKeyFingerprint` 表示 SPKI 公钥 SHA-256；自签证书同时生成/落库两种 pin，存量自签入站可由已存证书 PEM 现场派生。sing-box 订阅/链式出站只写 SPKI pin（`certificate_public_key_sha256`），不再把整证书哈希换编码塞入；只有一种 pin 时需要另一种 pin 的格式跳过该节点并注明原因（Loon 两种都可表达）。导入按字段名区分存储，sing-box 导入的 SPKI 不再写进 `certFingerprint`
- 链式 outbound 不再丢 pin：Xray 链式写 `pinnedPeerCertSha256`（整证书）、sing-box 链式写 SPKI pin，自签目标靠 pin 信任而非仅 `allowInsecure`/`insecure`；无法表达的 pin 组合显式报错。Naive 链式可信任已存证书 PEM。Reality 链式 `spiderX` 改用存储值
- Surge 修正：不存在的 `tls-profile` 改为官方 `client-fingerprint` 并映射取值（chrome/edge→`chromium-155`、safari/ios→`apple-26`、none 显式输出，firefox/android 等无等价物时跳过并注释；QUIC 不输出）；有 `ech-config` 时输出 ECH（无 config 的 query-only 仍跳过，Loon/QX 仍跳过）；Hysteria2 输出 `alpn`（缺省 `h3`）。导入识别 `client-fingerprint` 并逆映射
- Quantumult X `[server_local]` 可导入（此前整段静默丢弃），含 ss/trojan/vless/vmess 等与 ws/tls/reality/aead 拼写转译，坏行给出 skipped 警告
- sing-box：AnyTLS/SOCKS/HTTP/Naive 无 `multiplex` 字段，带 multiplex 的节点跳过而非静默丢弃；ShadowTLS helper tag 纳入去重，与同名节点不再撞 tag
- Reality 非默认 `spx`：VMess 分享链接补 `spx` 且可往返导入；mihomo/sing-box/Surge/Loon/QX 无此字段，非默认 spx 时跳过并注释，不再静默丢弃
- 前端 mihomo 预览多条目合并为单份 `proxies:`，不再拼接出重复键的坏 YAML
- 小修：mihomo `grpc-user-agent` kebab 别名可输出；WireGuard 缺密钥在 mihomo 给 skipped 注释；`type=raw` 导入归一化为 `tcp`；导入端口做 1–65535 范围校验（此前 70000 会回绕、0 会被接受）
- 存量影响：手工只填整证书 pin 的外部节点将不再出现在 sing-box 订阅（需补 SPKI pin），只填 SPKI pin 的节点不再出现在 mihomo/Surge/分享链接/QX；自签入站不受影响（两种 pin 自动生成/派生）。Surge 中 firefox/android 等指纹节点改为跳过注释，Chrome/Safari/iOS/Edge 节点改为官方 `client-fingerprint` 取值

## v4.3.28 (2026-12-28)

- 修复 ACME 域名解析到错误 IP 时静默失败：面板新建/编辑/启用 `certMode=acme` 入站时做保存时 DNS 预检（3 秒超时、只查 DNS 不连接），域名无 A/AAAA、解析失败，或任一地址族解析结果与节点登记 IP（`server_ip`/`server_ip_v4`/`server_ip_v6`/`extra_ips`，含 CIDR）不匹配时保存照常但明确警告并列出解析结果与节点 IP（中转入口/CDN/NAT 等特殊拓扑可忽略）；agent 证书缺失上报宽限由 10 分钟缩到 2 分钟，文案提示检查解析是否指向本机；概览页「需要处理」新增 running 但带 lastError 的内核（如 ACME 未签发），不再报了看不见
- 修复 Cloudflare Zero Trust 只保护 `/login` 时登出后重新登录被拒：退出登录改为整页跳转 `/login`（此前 SPA 路由不发真实 GET `/login`，CF 桥接 Cookie 过期后无法续签，要先报错再靠登录页自动刷新兜底）；顶栏/个人页/修改密码三处登出入口统一走同一函数，会话过期跳转原本即整页跳转，无 CF 场景不受影响

## v4.3.13 (2026-12-27)

- 修复 `flyx_fw` 防火墙转发链 **MSS 反向放大导致多跳中转断流**的严重缺陷：原先 `tcp option maxseg size set 1420` 会把客户端/隧道已协商好的更小 MSS（如 PPPoE / Clash TUN / IX 内网的 1228–1388）强行抬高到 1420，引发 PMTUD 黑洞和大包卡死；现修正为仅向下钳制 `tcp flags syn / syn,rst tcp option maxseg size > N tcp option maxseg size set N`（已通过真实 `nft -c` 校验）
- 优化 Cloudflare Zero Trust 登录体验：仅保护 `/login` 时，登录页（`getLoginMethods` / `checkCaptcha` / 密码 / Passkey / GitHub）检测到 CF Access Cookie 缺失或过期自动执行一次整页 `window.location.replace('/login')`（带 15s 防循环保护），免去手动刷新地址栏

## v4.3.12 (2026-12-27)

- 面板新增「**允许内网转发与探测（`allowPrivateTargets`）**」节点开关：
  - 在服务器新建/编辑弹窗即可一键开关（适用于 IX / VPC 内网中转与反测，如 `10.x` / `172.16-31.x` / `192.168.x`），无需 SSH 手改 `/etc/flyx-agent/config.json`
  - 在线节点保存后通过 `SetAllowPrivateTargets` 指令热更新内存策略并原子写入节点本地 `config.json`（免重启、不丢连接），离线节点将在重连后自动同步开启；一键安装脚本也会自动写入 `"allow_private_targets": true`
  - 安全边界保持不变：代理内核主动出站私网（`allow_kernel_private_egress`）仍默认拦截且不可由面板开启，云元数据与环回地址永远拦截

## v4.3.11 (2026-12-27)

- 精简 `flrx-linux-arm64.tar.gz` 为 Agent 专用轻量静态包（仅含 `flyx-agent` 与 `scripts/`，体积由 ~14 MB 降至 ~4 MB，适用于甲骨文云 Ubuntu / Debian ARM64 节点）
- x86 面板一键安装脚本优化：未开启「通过面板下载」且面板本机未预置 ARM64 二进制时，自动回退从对应版本 GitHub Release 下载 `flrx-linux-arm64.tar.gz` 并完成 `checksums.txt` SHA-256 校验与安装，免去手动配置

## v4.3.10 (2026-12-26)

- 新增 **Linux ARM64（甲骨文云 Oracle Cloud Ampere A1 适配）** 全静态链接二进制发布包 `flrx-linux-arm64.tar.gz`（基于 `aarch64-unknown-linux-musl` 静态编译，零 glibc 版本依赖，兼容 Oracle Linux 8/9、Ubuntu 20.04–24.04、Debian 11–13、Alpine 等全系 ARM64 发行版）
- 完善全链路 ARM64 多架构支持：
  - 面板在线自升级（`self_upgrade`）按宿主机架构自动选择 `flrx-linux-arm64.tar.gz` 或 `flrx-linux-amd64.tar.gz`
  - 面板代理缓存通道（`agent_cache` 与节点安装/升级脚本）支持同时缓存并按节点 `host_arch` 自动下发与校验 `amd64` / `arm64` 安装包（支持 x86 面板管理 ARM64 节点或 ARM64 面板管理 x86 节点）
  - 修复 `flyx-agent` 在 musl 目标下 `rlimit` 资源类型兼容问题

## v4.3.9 (2026-12-26)

- TLS 自签证书自动生成与指纹固定（`certMode = "self"`）：纯 Rust 生成 X.509 v3 ECDSA P-256 自签证书与 PKCS#8 私钥（含 SAN/BasicConstraints/EKU serverAuth），保存入站自动签发并写入 `certFingerprint` 供客户端固定校验（pinSHA256），Xray 与 sing-box 自动下发 `self-cert-in-*.pem` / `self-key-in-*.pem`，入站列表接口自动掩码私钥，切换证书模式自动清理
- 协议与安全加固：
  - Xray 纯链式中转入站（`outbound_id > 0` 且无直连分流）不再触发中转节点本地 `IPOnDemand` DNS 解析（纯中转节点使用 `AsIs`，混合节点将 `ALWAYS_FORBIDDEN_CIDRS` 精确限定到可直连入站），避免中转 DNS 泄漏/污染
  - sing-box 客户端订阅 Shadowsocks 自动将 `chacha20-poly1305` / `xchacha20-poly1305` 规范为 `chacha20-ietf-poly1305` / `xchacha20-ietf-poly1305`
  - `totp_disable` 与 `totp_setup_confirm` 对齐：原子删除 2FA 并轮换 `token_version` 吊销其他会话，同时为当前会话重签 Cookie/JWT
  - Cookie CSRF 防护新增 `Referer` 回退校验（缺失 `Origin` 时验证 `Referer` 同源性，拒绝跨站或非 http(s) Referer）
  - 服务监控 `http`/`https` 探测保留完整 URL 路径，且面板本机执行（`node_id = 0`）改为真实 `state.http`（含 SSRF 防护与 `statusCode` 记录）而非裸 TCP 探测
- 面板与 Agent 性能与并发优化：
  - 面板：`process_system_info` 与 `open_subscription` 落盘/渲染下沉至 `spawn_blocking`，拉取订阅不再跨 `.await` 持有连接池且免去重复 60s 内的 `BEGIN IMMEDIATE` 写锁；`tunnel_list`/`tunnel_get` 合并 `chain_tunnel` 批量查询消除 5N+1 SQL；删除隧道清理 `failover` 锁与 `ENTRY_PROBE_CACHE`（并增加 TTL 淘汰）
  - Agent：常规 10s 计数器轮询 `last_raw` 落盘节流至 60s（启动首次、apply/clear/settle、回退、裁剪仍立即 `fsync`），磁盘写入降低 6 倍；`StatsSettlement` 增加已删除订阅过期裁剪；`ReplayPersister` 启动预热 `journaled` 队列并将写盘移出 WS 异步循环，重启不再重复追加历史 nonce

- v4.3.8 全量源码安全审计、内核协议参数优化（结合 `233boy/sing-box` 规范）与运行时 Bug 修复：
  - **sing-box 与多内核协议优化**：`sing-box >= 1.14` 自动采用顶层 `certificate_providers`（消除 inline ACME 弃用警告），补齐 `dns` + `route.default_domain_resolver` 与 `direct` 出站 `udp_fragment: true`；修复 `route.rules` 中全局无策略 `resolve` 排在 `sniff` 与入站 `outbound_ip_strategy` 前导致策略失效和重复解析的问题；禁止 AnyTLS 渲染不支持的 `fallback` 字段，修复不可用链式目标在 `sing-box 1.13+` 输出已移除的 `block` 出站导致启动崩溃；Xray `freedom` 出站增加 TCP Keep-Alive 与 `tcpNoDelay` 调优；修复 Mieru 协议类型与 `portRange` 防火墙端口遗漏，禁止 UDP 协议（TUIC/WireGuard）绑定 TCP SNI mux
  - **客户端订阅参数对齐**：移除 sing-box 客户端 Hysteria2 出站中会导致严格解码崩溃的服务端字段 `ignore_client_bandwidth`；修复 sing-box VLESS/VMess 输出无效 `packet_encoding: "none"`；WebSocket `maxEarlyData` 默认补齐 `Sec-WebSocket-Protocol`；修复 Reality `realityShortId` 与逗号分隔 `shortIds` 同步；移除 Mieru 客户端订阅中误透传的服务端 `listen` 字段
  - **高危安全与防入侵加固**：修复状态页主题预览接口 `/api/v1/status-theme/preview` 允许 `.html`/`.svg` 导致主域沙箱逃逸 Stored XSS 的高危漏洞（严格限制静态位图并强制 `default-src 'none'; sandbox` CSP）；加固 `install-panel.sh` / `install-agent.sh` 与 root 自升级助手（全面防符号链接提权、防未经授权版本降级、补齐 `flyx-panel-upgrade.service` 沙箱隔离与临时目录清理）；修复 WebAuthn CBOR 解析器整数溢出
  - **Agent 与面板稳定性/性能修复**：修复 `cleanup_conntrack` 未按 FLYX DNAT 标记过滤导致误杀 443/WSS 无关连接；修复宿主机防火墙端口重定向缺少 `fib daddr type local` 劫持 Docker/转发流量；将 `Firewall*` 命令隔离至独立控制通道防被 600s 升级阻塞回滚；修复 `sing-box` 首次安装 `v2ray_api` 探测顺序错误、泛域名 ACME 证书误报、SNI mux 校验失败误停 443、IPv6 转发丢 SLAAC 路由、`r2d2` 连接跨 `.await` 死锁风险、单飞标志缺 RAII 守卫与 `SqliteCustomizer` 每次借用重复执行 PRAGMA 的性能开销

- v4.3.7 加固 `flyx-agent` 私网出站守卫并修复返回面板界面偶发 `Request failed with status code 502`：
  - `egress_guard` 新增 `ct state established,related ct direction reply` 规则，默认放行内网专线/IX 入口主动连入本地代理入站的回包（不开任何私网开关即可正常作为内网入口的落地节点），同时严格保持操作系统层封禁代理内核主动发起新建私网连接
  - 将 `allow_private_targets`（仅控制 Agent 自身内网转发与拓扑反测）与新增的 `allow_kernel_private_egress`（默认 `false`，控制代理内核主动向私网发起出站连接）彻底解耦，开启 `allow_private_targets` 后代理落地用户（含 Snell/Mieru）仍无法扫描内网入口机
  - 前端对 `GET` 及严格白名单内的纯只读 `POST` 接口增加短暂退避自动重试（命中 `502/503/504/52x/ERR_NETWORK` 时自动重试 2 次，写操作绝不重试），为页面唤醒轮询增加防惊群缓冲，统一已缓存页面返回静默刷新，并将原始 `Request failed with status code 502` 转为友好中文提示

- v4.3.6 增强「外部入口（无 Agent）」入站中转体验：支持在外部入口多跳隧道创建中转/转发时手动指定「下一跳端口（`nextHopPort`）」，直接复用外部入口机上已配好的目标端口；当隧道为「外部入口 → 入站所在节点」两跳结构时，支持一键开启「外部入口直连入站端口（`directInbound`，默认开启）」，不下发冲突的 nft 规则、不占用额外端口，同时完整生成订阅与拓扑

- v4.3.5 修复外部入口（无 Agent）绑定入站中转或删除中转时误报「节点离线，中继转发规则未下发」的问题；修复中转「检测」在外部入口上误报「探测服务器离线」（改为由下一跳反测外部入口或跳过未配反测端口的首跳）；中转弹窗与线路列表新增展示并支持一键复制「外部入口请转发至：`下一跳IP:端口`」

- v4.3.4 修复外部入口（无 Agent）在概览页「需要处理」、服务器在线率卡片、服务器卡片列表、服务器分组标题以及主机监控页被误判为「离线」的问题；概览卡片改为清晰显示蓝色 `外部入口` 状态并单独标注外部入口数量

- v4.3.3 新增「外部入口（无 Agent）」完整模式：支持将无法安装 Agent 的第三方转发/NAT 入口机作为服务器登记入面板（可选填写拓扑反测端口 `probe_port`，不接受 Agent WS 连接、不触发离线告警、不计入探针离线统计、不显示于公开状态页、`nft_sync` 自动跳过、自动拦截入站/防火墙/443 复用/安装脚本/升级回退等 Agent 专属操作，并支持备份导出导入）；多跳隧道支持直接选择外部入口作为入口服务器（单跳端口转发及中转/出口自动禁止），隧道诊断支持由下一跳反测外部入口，入站中转绑定的订阅节点自动使用外部入口 IP 与端口

- v4.3.2 区分并严格隔离 RC 预发布与正式版升级通道：安装 RC 版本后，面板检查更新、页脚更新角标、节点 Agent 升级与发布包缓存默认自动跟踪 RC 预发布通道，不再把正式版混入 RC 通道导致误升回正式版；在系统设置与节点升级弹窗新增「正式版 / RC 预发布」通道切换器；修复后端预发布版本号字典序比较导致 `rc18 < rc9` 排序错误与误判降级的问题

- v4.3.1 优化宿主机防火墙弹窗界面、字体层级与控件对齐：修复 Radix `Switch` 忽略子节点导致 3 个核心功能开关与限流开关缺少文字标签的问题（改为清晰的卡片开关与显式状态文字）；修复新建连接限流下拉框与输入框折行错位及 `burst` 标签溢出边框问题，整理为紧凑单行自然语序排版；统一表单标签字号与等宽数字字体，简化头部与环境状态栏布局

- v4.3.0 新增宿主机 nftables 防火墙管理（独立表 `table inet flyx_fw`）：支持自定义入站规则（SSH/HTTP/HTTPS/落地端口/端口范围/协议、按顺序匹配放行或拒绝、来源 IP/CIDR 与面板节点 IP 联动白名单、新建连接限流）、本机端口重定向转发（`redirect`）、ICMP 开关（IPv6 NDP/SLAAC/DHCPv6 始终保活）、自动联动放行本节点入站/端口跳跃/443 SNI 复用/ACME 80 与 FLYX DNAT 转发（含可配 MSS Clamp）、Docker 动态实时探测（支持先装 Agent 后装 Docker，提供关闭/标准放行/严格管控三种模式）、信任网卡放行、SSH 锁死预检拦截、60 秒确认倒计时与超时/失联自动回滚（未确认不落盘，重启自动安全恢复）、UFW/firewalld 冲突检测与确认后经 root helper 一键安全接管，并纳入面板备份导出与恢复

- v4.2.7 入站协议、端口分配与延迟创建 nftables 表优化：修复 SS2022 创建入站时前端加密方式下拉菜单因过滤默认选中项导致界面显示 `2022-blake3-aes-256-gcm` 但实际下发 `2022-blake3-aes-128-gcm` 的问题；优化 Mihomo/Clash 订阅节点参数（仅在真实启用 TLS 的协议/节点上输出 `skip-cert-verify`，移除 Shadowsocks 在关闭 UDP-over-TCP 时多余的 `udp-over-tcp-version` 字段）；新建服务器默认可用端口范围调整为 `1-65535`（支持手动指定 1-65535 任意端口，自动分配优先使用 10000-65535 再回退 1024-9999）；`flyx-agent` 改为按需延迟创建 `table inet flyx` / `table inet flyx_quota`（无转发规则和封禁端口时不残留空表、不强制修改 `ip_forward`）

- v4.2.6 修复 `flyx-agent` 内核 `egress_guard` 误拦云厂商私网/CGNAT DNS（如阿里云 `100.100.2.136`/`100.100.2.138`、AWS `169.254.169.253`/`172.31.0.2` 等）导致 ACME 申请证书报 `write: operation not permitted` 或域名解析反复超时变慢的问题（仅对 `/etc/resolv.conf` 中的宿主机 DNS 放行 UDP/TCP 53 端口，IMDS 80 端口及其他内网服务仍保持全拦截）

- v4.2.5 修复面板在线自升级一直转圈问题：`--self-upgrade-apply` 在 `#[tokio::main]` 内嵌套 `rt.block_on` 导致 panic 并残留 `request.processing.json`；补齐 `flyx-panel-upgrade.service` 的 `CAP_SYS_PTRACE` 权限以允许健康检查校验 `/proc/<MainPID>/exe` 哈希；增加 panic 捕获与过期 `request.processing.json` 自愈，`install-panel.sh` 同步清理残留升级状态

- v4.2.4 修复面板一键安装节点脚本 `umask 077` + `chmod +x` 导致 `/usr/local/bin/flyx-agent` 权限为 `0700`、`User=flyx-agent` 启动报 `203/EXEC Permission denied` 的问题（改用显式 `0755 root:root` 并补齐临时目录清理）

- v4.2.3 公网安全加固：公开状态页历史查询 15s 有界缓存防 SQLite 聚合 DoS；Cloudflare Access 前置按 IP 限流；TOTP 管理接口限流；多租户转发排序限流/500 条上限/单事务与批量重下发去抖；订阅拉取 IPv6 按 /64 归桶限流；消除禁用管理员密码登录时的用户名枚举；加密 Gist 恢复改为校验 AEAD 解密后的内层 exportedAt；安装脚本拒绝 config.json.tmp 与 DATA_DIR/flyx.db 符号链接

- v4.2.2 安全加固、代理协议与 Mihomo/OpenClash 对齐修复：面板自升级独立校验官方 checksums 与 O_NOFOLLOW 拷贝并补齐 CAP_SETUID/CAP_SETGID 与数字 GID；singbox acme 符号链接 TOCTOU 修复；内核 EgressGuard 独立链与 ct state established,related 防止回环 SSRF 与下行限速/计数被截断；IPv6 conntrack 清理；sing-box SS/Naïve network 数组与 Hy2 链式出站修复；AnyTLS 每入站随机填充方案；sing-box 链式 resolve 顺序与 1.12+/1.13+ 订阅兼容；SIP022 SS-2022 链接、IPv6 括号、Reality spx、Mieru port-range、Hy2 Mbps、WireGuard 裸 IP 与 OpenClash 标准 2 空格 YAML 缩进对齐；Agent 计数器墓碑淘汰与转发暂停/恢复状态机修复；stats_grpc HTTP/2 4MiB 窗口与 sni_mux 断连立即 shutdown

- VLESS/SS2022 P1 修复：后端组合校验（保存显式报错）、不支持即跳过、SS2022 分享链接 SIP022、SS 链式凭据按开关选、ShadowTLS 不宣称 UDP、plugin 归一、自签下发 insecure、flow 统一门控；Xray 配置统一现行 schema（users[]/扁平出站），节点 Xray 需 ≥ v26.5.9，旧核心会静默忽略未知字段

- AnyTLS 参数补齐：服务端 `padding_scheme` 可在入站表单配置（逐行校验格式），未配置下发面板默认方案（非 sing-anytls 全网默认，`stop=0` 关闭）；客户端 idle-session（检查间隔/超时/最少空闲会话，默认 30s/60s/1）可配置并下发到 mihomo、sing-box（时长字符串）、分享链接与链式出站，导入的 anytls 链接/Clash/sing-box 节点保留该参数

- 迁移事前审计三处修复：安装脚本递归 chown 排除 sing-box `acme` 证书库（内核属主、私钥 0600），agent 启动递归自愈 acme 子树属主/权限；tune 持久化改为原地截断写（unit 只放行单个 tune 文件，原子 rename/删除在 ProtectSystem=strict 下必失败），restore 清空不删文件；安装脚本检测 `flyx-agent.service.d/*.conf` drop-in 并在改动前中止，启动验证增加 AmbientCapabilities 实测

- 面板一键安装脚本与 `install-agent.sh` 对齐：嵌入同一 canonical agent unit（非 root `flyx-agent` 用户、AmbientCapabilities、完整 CapabilityBoundingSet 含 CAP_CHOWN、sysctl tune 文件与完整沙箱）；存量 root 形态节点重跑安装脚本安全迁移（备份、停服迁移属主、保留同节点 config、启动验证、失败自动回滚），面板内 agent 升级不强制改单元

- 面板内在线升级：设置页检查更新后点升级按钮升级面板自身——确认已发布 Release、官方包 checksums SHA-256 校验、安全解包与 `--version` 冒烟后由 root systemd path-unit helper 应用（固定路径白名单、备份、健康检查失败自动回滚）；降级需二次确认；旧版本首次启用需以 root 重跑一次 `install-panel.sh` 安装触发单元

- TOTP 两步验证：个人资料页扫码添加（二维码本地生成）、一次性恢复码、密码登录叠加验证码（通行证/GitHub 不叠加）、管理员可重置他人两步验证；secret 主密钥加密存储，加密备份含、明文备份掩码

## v4.2.1 (2026-12-23)

- 存量入站预检：入站页列出全部违规存量入站（与渲染同口径收集多错），升级前可先清理；违规入站会阻断其所在内核同步（旧配置继续运行）
- 协议完整性复查 P1+P2 清零：ShadowTLS v2 认证、WireGuard 字段语义、前端编辑保存清字段、packetEncoding 口径、sing-box/mihomo ShadowTLS 与 ws/grpc 不再静默降级、dialer-proxy/detour 悬空只跳该节点、链式 decryption-only 不降级明文、远程源 0 节点/骤降不清空存量
- 导入警告接线：导入/远程源跳过原因可见，last_error 只存分类计数不落凭据；decryption-only 节点全格式跳过带注释
- 行为变化：encryption-only/裸 vlessEncryption 标志、relay 白名单开启但无中转出口等存量形态保存/渲染显式报错，需按预检清单清理；死字段与死接口删除
- 同步并行化+总截止、config key 大小写 canonical、master_key 迁移不删不可解密恢复行

## v4.2.0 (2026-12-22)

- AnyTLS padding_scheme/idle-session；VLESS/SS2022 与八协议 P1+P2 配置完整性

## v4.1.17 (2026-12-22)

- 迁移 acme 属主保护+tune 原地写+drop-in 检测

## v4.1.16 (2026-12-22)

- 面板一键安装 agent 单元对齐 canonical 非 root 形态，存量 root 节点重跑脚本安全迁移

## v4.1.15 (2026-12-21)

- mieru /run/mita 纳入目录修复覆盖；手动修复命令补祖先 chmod；panel 自升级 helper 显式 caps

## v4.1.14 (2026-12-20)

- 修复无 CAP_CHOWN root agent 下 acme 目录 chown 失败阻断 sing-box 启动

## v4.1.13 (2026-12-20)

- agent 特权面收敛：helper unit 名随机化、helper 子进程最小 caps、修复脚本 symlink 复检

## v4.1.12 (2026-12-19)

- agent 升级进度终态：重连确认完成、超时兜底、前端对账与手动刷新

## v4.1.11 (2026-12-19)

- 旧前端自愈：版本不一致自动硬刷新、PWA autoUpdate、公共版本接口、index/sw no-store

## v4.1.10 (2026-12-19)

- 升级成功刷新强制清 PWA 缓存；版本号统一取后端运行时版本

## v4.1.9 (2026-12-19)

- 修复 ACME 证书未签发误报（检测三态、acme 目录 agent 可读、宽限期首次见到起算）

## v4.1.8 (2026-12-19)

- 安全审计修复：TOTP 登录 fail-closed、confirm 限流与绑定失效旧 session、恢复码升 80bit、慢请求日志 token 脱敏
- 设置页升级能力单一数据源，左右显示一致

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
