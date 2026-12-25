### 本次更新内容（v1.19.36-r1）

- **同步上游内核至 v1.19.36**：合并上游 `MetaCubeX/mihomo` 最新提交（`d3dadabf`），新增 NaiveProxy（出站/入站/UoT）、Sudoku v2（`tsudoku`）、SSH `ssh-mldsa44-ed25519` 算法及 `mihomo yq` 子命令，并确认新协议兼容代理 IP 池。
- **修复切换订阅与关闭 TUN 的内存释放**：热重载时显式关闭旧 `rule-providers` / `proxy-providers`、释放旧 DNS 缓存与连接、清理 GeoData 全局 staging 缓存（活跃规则改为规则级 epoch 缓存），并在配置重载与 TUN 关闭后执行两阶段 GC + `debug.FreeOSMemory()` 归还空闲内存页。
- **修复核心稳定性与并发问题**：
  - 消除 DNS 查询超时/取消时的后台重查风暴，关闭旧 Resolver 时立即取消在途查询；修复 `LookupIP` 空结果吞错与忽略 `ctx` 取消的问题。
  - TCP 拨号遇到不可恢复错误（`ECONNREFUSED`、TLS/X.509 证书错误、取消/超时等）时快速失败，不再盲目重试 10 次；双栈与并行拨号胜出后立即取消落败连接。
  - 为节点组测速（`GroupBase.URLTest`）增加并发上限（16），避免大节点组测速时连接抖动。
  - 修复 `URLTest` 首节点绕过 `tolerance` 与 `uint16` 溢出，修复 `URLTest`/`Selector`/`Fallback`/`GroupBase`/`tunnel`/`statistic` 多处并发数据竞态。
