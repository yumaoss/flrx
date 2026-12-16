# 中危修复第三批（M11、M17、M21）

在 H1–H5 + 中危第一、二批基础上。

## M11 内核下发上限与白名单
- apply 入口统一校验、超限整单拒绝：processes ≤64（Snell 每入站一进程）、每进程 args ≤16/单 arg ≤512B、env ≤16/值 ≤512B、files ≤128/单文件 ≤16MiB/总 ≤32MiB、extras ≤8、geo_data ≤16、单次 apply 累计下载配额 320MiB（主二进制+extras+geodata 流式计数）。
- args 模板白名单：xray/singbox 空或 `run -c <safe>.json`，snell 空或 `-c <safe>.conf`，mieru 空或 `run`；额外 flag/绝对路径/穿越拒绝。进程 bin 必须为空或在 extras 声明。env 拒绝 LD_*/DYLD_*/PATH 等注入类键。restore 持久化 meta 前同样校验。
- 归档：条目 ≤4096、声明总解压量 ≤512MiB、单文件提取 ≤256MiB、120s 超时；绝对路径/`..`/反斜杠整单拒绝，目标二进制为链接拒绝安装。

## M17 命令池优先级/超时/序号
- 鉴权/解密/重放校验通过后才占池。控制类按资源三条串行 lane（nft/kernel/tune，有界队列 64、FIFO），探测/只读类独立信号量池 16，未知命令进探测池；满时回明确错误而非静默丢弃，封禁/卸载永不被长探测挤掉。
- 分类超时（ping 5s … KernelApply 600s）：探测超时丢弃回错；控制超时回"结果未知、后台继续"但不取消不可中断操作，lane 等其完成保序。本地接收序号保证同资源按序执行；断线后排队未执行的旧会话控制命令跳过。

## M21 SNI mux 分片 fail-closed
- ClientHello 跨 TLS record 重组（总 ≤64KiB、record ≤512、5s 超时），任意分片边界正确解析 SNI；原始字节逐字节转发不重构。
- 四分类：带 SNI 按路由（allow 不命中断开）、合法无 SNI 走 fallback、非 TLS 走 fallback、形似 TLS 但截断/畸形/超限一律断开永不落 fallback。SNI 路由目标强制 loopback，allow 为空配置报错；路由打源 IP 审计日志。
- 残余：后端 nft allow 对 loopback 恒放行，面板须把入站白名单镜像到 route.allow 并尽量开 proxy_protocol；存量 SNI 路由指向非 loopback 的配置将加载失败。

## 验证
- `cargo test --workspace -- --test-threads=4`：121 passed，1 ignored，无警告。
