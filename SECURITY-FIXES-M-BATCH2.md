# 中危修复第二批（H6、M5、M13、M22–M26）

在 H1–H5 + 中危第一批基础上。

## 备份（H6/M23）
- 导出支持口令加密：`password`（≥8 位）→ PBKDF2-HMAC-SHA256 310,000 轮 + AES-256-GCM 自描述信封，解密拒绝 KDF 降级（<100k）与 DoS 参数（>2M）。明文导出保持兼容但标注 `containsSecrets`/`sensitiveCategories`/`includedTypes` 与响应头；导出/导入写审计日志。
- 导入敏感字段默认跳过并逐项列出 `skippedSensitive`（即预览），`confirmSensitive=true` 才落库：global_sub_token、admin/global client 凭据、含 secret/token/password/private_key 的 config 键、用户密码哈希、新用户/新节点/新入站整条；`jwt_secret` 永不导入；弱 node secret（<32 字符）即使确认也拒绝；证书路径越界即使确认也剥离；私网目标转发未确认跳过。导入后不再自动同步 nft/内核，响应提示手动同步。
- 行为变化：全量恢复需二次确认导入 + 手动同步；前端未改，需引导管理员设导出/导入口令。

## 私网目标与探针（M5/M22）
- `allow_private_target` 降级为面板意图，私网还需 Agent 本地策略双条件：`--allow-private-targets` / `FLYX_ALLOW_PRIVATE_TARGETS` / config.json `allow_private_targets`（默认关）。元数据（169.254.169.254、ECS/阿里云 IMDS、fd00:ec2::254）、loopback、link-local、CGNAT、benchmarking、保留段及嵌入形式永远拒绝。转发与全部 probe 统一判定。
- ping/traceroute 只传已校验 IP 字面量 + `-4`/`-6`，解析应答逐个校验、混排整单拒绝，消除 DNS rebinding TOCTOU。
- 兼容性：靠面板字段放行私网转发的部署需在对应 agent 开本地策略并重启；转发到 127.0.0.1 本机服务永远拒绝，改走节点私网 IP+本地策略。

## 端口跳跃（M13）
- hop 起始 ≥1024、范围宽 ≤16384、不得覆盖其他入站端口、不同入站 hop 范围不得重叠；白名单/限速按 (inbound, port) 建模，同入站多端口不再取并集/最大值放宽（重复条目限速取更严者）。

## 认证强度（M24/M25/M26）
- Agent 启动校验 node secret：≥32 字符、不同字符 ≥8、非纯数字、非短串重复；弱 secret 拒绝启动。明文 ws 仅 loopback 或显式 `--allow-insecure-ws`/`FLYX_ALLOW_INSECURE_WS=1`，其余拒绝（config 与每次重连双检）。KDF 强化未做，靠 secret 强度兜底。
- `JWT_SECRET` 显式配置 <32 字节拒绝启动；未配置自动生成不变。
- 登录按账号+IP 递增锁定：10 次连续失败锁 60 秒、翻倍至 1 小时，成功清零（内存态，重启清零）；新建/改密拒绝弱口令黑名单、与用户名相同、纯数字<16/纯字母<10、重复/顺序串，存量密码登录不受影响。

## 验证
- `cargo test --workspace -- --test-threads=4`：111 passed，1 ignored。注：debug 构建下 PBKDF2 较重，集成测试全并行在低核机器上可能超时抖动；限 4 线程稳定通过。集成 mock agent 修复了 WS Ping 帧退出读取循环的问题。
