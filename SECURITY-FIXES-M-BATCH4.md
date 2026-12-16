# 中危修复第四批（M6、M7、M20）— 审查项全部完成

在 H1–H5 + 中危第一至三批基础上。至此审查报告 H1–H6、M1–M26 全部修复。

## M6 权限降级 fail-closed
- root agent 降级不可用（缺 CAP_SETUID/SETGID/NET_BIND_SERVICE 或 uid 冲突）拒绝启动内核，绝不以 root 跑第三方内核；仅 `FLYX_ALLOW_KERNEL_AS_AGENT=1` 显式放行并 warn。
- 每内核独立数值 uid/gid（61100 起，冲突 fail-closed；有 `flyx-kernel-<type>` 系统用户则优先）。非 root agent 带 ambient caps 时同样降级。内核目录 agent 属主 + 内核 gid 组读 0750/0640，跨内核不可读、内核不可改自身配置/meta。
- 子进程 rlimit（NOFILE/NPROC/FSIZE/CORE=0）+ PR_SET_NO_NEW_PRIVS，保留 ambient CAP_NET_BIND_SERVICE，其余 caps 清空。

## M7 agent 最小权限（scripts/）
- 专用系统用户 `flyx-agent` 运行；install 幂等建用户、迁移存量 root 数据目录属主，uninstall 非 purge 保留数据与用户。
- Ambient/Bounding caps 最小集：NET_ADMIN、NET_RAW、NET_BIND_SERVICE、SETUID、SETGID、CHOWN、KILL（逐项理由见 unit 注释）；不给 DAC_OVERRIDE/SYS_ADMIN/SYS_PTRACE。
- 沙箱：ProtectSystem=strict、RestrictAddressFamilies=inet/inet6/unix/netlink、SystemCallFilter=@system-service+setuid 等（EPERM 不杀进程）、RestrictNamespaces 等。未加 ProtectKernelTunables（打断 tune）、MemoryDenyWriteExecute（Go 内核未审计）。
- 残余：特权 helper 拆分未做，agent 仍持 SETUID+NET_ADMIN；seccomp/namespace 与第三方内核兼容性需现网实测，unit 注释标了首个放宽旋钮。

## M20 下载校验
- 面板：pinned SHA256 清单（Snell 已有真实哈希迁入）；xray/singbox/mieru 无 pinned 时必须由管理员在配置 `kernel_sha256_overrides`（JSON：内核→版本→arch→sha256）提供，否则启用同步明确报错；`latest` 不可 pin 拒绝；未知内核拒绝；mirror 不改哈希；该配置键纳入备份敏感清单。geodata 无哈希不下发（协议无 sha256 字段，已配置 geodata 明确报错，面板此前恒下发空数组）。
- Agent：只认规格内 sha256，同源 .dgst/checksum 文件不再作期望值来源；无哈希拒绝下载（extras/geodata 同）。meta 记录已装二进制哈希，每次 apply/启动复验，不符重装或拒绝；版本变化无 download 明确报错。

## 迁移顺序（重要）
1. 先升级面板，为 xray/singbox/mieru 填具体版本 + `kernel_sha256_overrides` 各架构哈希（从可信渠道取得）。
2. 再升级 agent（install 脚本自动建用户/迁数据）；旧 meta 无记录哈希的已装内核首次 apply 会重装、restore 启动会被拒直到面板重新下发。
3. Snell 6.0.0 无 armv7l pinned，该架构需管理员补哈希。

## 验证
- `cargo test --workspace -- --test-threads=4`：130 passed，1 ignored（root 降级实测），无警告。脚本 `bash -n` 通过。

## 部署测试追加修复（2026-12-16 现网实测）
- 内核安装不再要求手填版本/哈希：选 latest（或未 pin 的具体版本）时，面板查询官方 GitHub Release，解析具体版本并把各架构 asset 的 sha256 digest pin 入 `kernel_sha256_overrides`，之后安装按 pin 校验；已 pin 哈希与官方 digest 不一致时硬报错拒绝覆盖。Snell 仍走内置 pinned。
- VLESS Encryption 的 `decryption: "auto"` 占位值会在同步时明确报错（此前会让 Xray 启动崩溃）；须关闭 Encryption 开关或填 `xray vlessenc` 生成的 mlkem768x25519plus 密钥串。
