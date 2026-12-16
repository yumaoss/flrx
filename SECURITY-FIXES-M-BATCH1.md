# 中危修复第一批（M1–M4、M9/M10、M12、M14–M16、M18/M19）

在 H1–H5 修复版基础上。M8（socks/http 开放代理）已在 H1 中一并修复。

## 计费计数（M1/M2/M3/M4/M14/M18）
- Agent：转发 plan 整单校验（forward_id≤0、端口 0、protocols 空/非法/重复、bind 非法、重复 (bind,port,proto) 及 wildcard 与 specific 重叠全部拒绝，不再默认全开）；paused 规则不渲染 DNAT；计数加 ct mark + 原始 daddr 区分同端口不同 bind；input/output 镜像链计 DNAT 到本机流量；apply flush 前结算计数折入持久化 offset，样本单调、DNS 翻转不再制造丢失窗口；删/改规则后清理 conntrack 旧流；状态持久化失败上抛；配额封禁独立持久化与 paused 取并集，`paused=false` 不能解封；启动全量对账清理残留表；规则上限 4096，DNS 32 并发+总时限 30s 且不持 apply 锁，封禁走独立锁。
- 面板：样本去重取最大值；generation 与最近下发绑定，不匹配忽略且不推进 baseline（样本 generation 为 Agent 最近 apply 的 plan generation，offset 结算保证总量单调，跨 generation 只计差额）；拒绝超 i64/负数，饱和加法防溢出变负；单周期 delta 按 10 Gbit/s×elapsed 封顶，首样本 ≤1 TiB；计费整批 Immediate 事务，任一错误回滚且 baseline 不推进。
- 残余：面板重启后首帧 generation 采纳为基线（仍受 delta 上限约束）；agent 跳过规则回传（skipped 列表）待协议改动；conntrack 按端口清理有极小误杀窗口；机器重启丢失未上报尾量。

## 内核渲染白名单（M9/M10）
- kernel×protocol 白名单，未知协议不再 settings 整包透传；Trojan/AnyTLS/Naive/Hysteria2/TUIC 必须 TLS/Reality；SS method 空/none 拒绝；sing-box ShadowTLS 组合拒绝静默降级；Mieru+mux 拒绝，Snell+mux 改绑 loopback+mux 端口；WireGuard 显式渲染（Xray secretKey/peers、sing-box private_key/peers），永不下发 peer 私钥；TLS 对象字段白名单；证书路径限 /etc/ssl、/etc/letsencrypt、/var/lib/flyx*、/opt/flyx 且无 `..`。
- 升级注意：证书放在其他目录的入站需迁移路径或改配置；此前靠未知协议透传/明文 trojan 等配置运行的入站将明确报错。

## 转发归属与限流（M12/M16）
- 普通用户 inIp 须命中节点地址集（含 CIDR、隧道 connect_ip），自选 inPort 不得命中保留端口表（1024 以下 + 约 50 个服务端口），自动分配跳过保留端口；管理员豁免；存量规则未改端口/IP 时 grandfather。残余：保留表外的本机服务端口仍可被占用，根治需 Agent 上报监听清单。
- 普通用户转发写操作限流（单条 30/60s、批量 6/60s，管理员豁免）；同节点同步 1.5s 去抖合并（响应不再等 Agent，失败只记日志）；batch-toggle 改单事务+每节点一次同步；DNS 解析 4s 超时。

## 遥测与远程源（M15/M19）
- per-node 令牌桶（遥测 burst 6 回填 0.5/s，SystemInfo burst 10 回填 2/s），超限在 DB 工作前丢弃；样本数组 ≤8192、字符串/枚举白名单上限；nonce 清理每分钟至多一次；遥测 DB 移出 WS 任务（spawn_blocking+per-node 串行）；SystemInfo 广播每节点 5s 节流。
- 远程订阅源单源上限 3000 节点（超限截断并记 last_error），字段长度上限、入库前去重；订阅列表批量统计与选择器缓存。残余：公开订阅拉取仍全量 collect+渲染（有 120 次/分钟限流）。

## 验证
- `cargo test --workspace`：94 passed，1 ignored（agent 34、common 16、panel 单元 28、panel 集成 16）。
- 集成测试 mock agent 改为回显真实下发 generation，与新绑定语义一致。
