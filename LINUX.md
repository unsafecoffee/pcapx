# PCAPX 0.6.0 · Linux 现场手册

适用 Linux x86_64。只读已有的未压缩 PCAP / PCAPNG，按帧内时间筛选。可以只拷贝静态可执行文件 `pcapx`。运行时无需安装、管理员权限、后台服务、Python、tcpdump 或 Wireshark。请准备可读的抓包目录、可写的临时目录和输出位置。输出文件名或结果目录须未被占用。

```sh
sha256sum -c pcapx-0.6.0-linux-x86_64.tar.gz.sha256
tar -xzf pcapx-0.6.0-linux-x86_64.tar.gz
cd pcapx-0.6.0-linux-x86_64
./pcapx --version
```

## 发生故障时先选操作

| 手头有什么 | 优先操作 | 得到什么 |
| --- | --- | --- |
| 抓包还在循环覆盖，刚刚报错 | 立即用 `preserve` | 先保存已有命中，再等后续报文，附来源和校验记录 |
| 只有一个日志时间，文件已静止 | `locate` 或直接 `slice` | 精确命中的源文件或一个可交给 Wireshark 的小包 |
| 有请求 ID，怀疑标记跨包、跨槽 | `diagnose --id … --report …` | 组成这次命中的文件、帧号、偏移及 ACK 证据 |
| 有很多条报错日志 | `batch --log …` | 一轮查出所有时间点，合并导出，保留未命中行号 |
| 两端分段方式不同、时间不一致 | 两端各导出一份，再用 `diff --clock-from …` | 按 TCP 序列位置比较内容，给出时钟差区间 |
| 想知道哪些旧包值得人工复查 | `cleanup --keep-from … --keep-to …` | 只读清单和保护原因，永不移动或删除源文件 |

## 1. 抢救还在覆盖的五个文件

在输出盘运行。把 `/data/pcap` 与时间换成现场值，结果目录放在抓包目录外，父目录要存在。示例按北京时间解释日志。tcpdump 按文件大小保留五个循环槽位时，可用 `-C 100 -W 5`，其中 `-n` 控制名字解析，槽位数量由 `-W` 指定。已有抓包无需更改启动参数。

```sh
./pcapx preserve /data/pcap --at '2026-12-25 14:32:50' --tz +08:00 \
  --before 10s --after 5s --allow-tail -o incident-001
```

- 第一轮立即读当前可见文件，优先处理首帧时间较早的文件。对命中部分逐份校验、落盘、记录来源。顺序只影响抢救优先级，所有筛选均按实际帧时间执行。
- 若窗口结束时间在未来，默认最多等 30 秒，轮询间隔 `--poll 250ms`，最短 10 毫秒。`--wait 0s` 只读取当前一轮。历史窗口无需等待。等待上限只约束轮询等待，磁盘读写可能让总耗时更长。
- 再次见到同名文件，验证原有前缀是否相同。确认追加时只收新增的完整帧，包括上次未写完的记录。内容换代时分开保存，记录 `rotations` 和 `rotation_risk`。
- 成功后查看 `incident-001/fault.pcapng`、`manifest.json` 和 `journal.ndjson`。清单含 BLAKE3 校验值、源文件、代次、原始帧范围和输出起点。合并完成才清理本次产生的分片。中断或严格校验失败时，已经落盘的分片保留在 `parts/`，可结合日志逐份复核。零命中返回非零，不发布空抓包。
- 先看 `published`，再分别检查 `partial`、`rotation_risk`、`wait_limited` 和 `coverage`。轮询间已被完全覆盖的内容、仍在 tcpdump 缓冲区中的记录无法恢复。`--require-coverage` 会拒绝发布检测到换代、等待受限或窗口边界不足的结果。

## 2. 按时间定位和裁剪

```sh
./pcapx timeline /data/pcap --tz +08:00
./pcapx check /data/pcap --tcp --tz +08:00
./pcapx locate /data/pcap --at '2026-12-25 14:32:50' --tz +08:00 --before 10s --after 5s
./pcapx slice /data/pcap --from '2026-12-25T14:32:49.900+08:00' \
  --to '2026-12-25T14:32:50.100+08:00' -o fault.pcapng
```

- `timeline` 按各文件最早帧时间排列，同一时刻按路径排序。`check` 汇总空文件、缺时间戳、乱序、截短、文件范围重叠和间隙。`--tcp` 统计重组缺口、重复、冲突和缺少握手等情况。文件时间范围之间没有记录，可能只是没有流量。
- `locate` 逐帧复核命中，零命中可正常退出。`--candidates` 只用文件范围初筛，时间空洞可造成多选。`slice` 可独立执行，提取全部匹配帧，含纯 ACK、UDP 和非 IP。零命中返回非零。对需要更多 TCP 证据的场景，加 `--tcp-context`，见下一节。
- 按文件头识别 `test.pcap0` 到 `test.pcap4`、无扩展名文件及混合格式。可指定单文件，或给目录加 `-r` 递归，跳过目录内的符号链接和特殊文件。不同抓包点分目录处理。默认忽略在目录中发现的带本工具标记的派生包，可用 `--include-derived` 或直接指定文件。旧版无标记的导出仍可能重复计入。
- 时间窗为 `[from,to)`，含起点、排除终点。`--at` 前后各默认 30 秒，分别用 `--before`、`--after` 调整。支持 `ns/us/ms/s/m/h/d`、小数和裸秒数。单侧可以是 0，整体窗口必须非空。
- 无偏移的日期默认按执行程序机器的本地时区解释。建议显式传 `--tz +08:00`、`--tz UTC` 或 `--tz Asia/Shanghai`。命名时区依赖系统时区数据，夏令时歧义需明确偏移。自带 `Z` 或偏移的时间按该时刻计算。Unix 时间可写 10、13、16、19 位整数，分别对应秒、毫秒、微秒、纳秒，也可写 `1700000000.123456789` 或 `1700000000123ms`。
- 导出依次保留各文件内原始帧顺序。重叠和乱序文件不会全局逐帧重排或去重。保留捕获字节、抓取长度、原始长度、链路类型和纳秒时间，亚纳秒精度向下取整。不同源接口分别输出。原始注释、接口名称、统计块等附加信息不复制。

## 3. 用随包样本验证跨文件重组

样本时间顺序为 `2 → 3 → 4 → 0 → 1`。请求标记 `12 34 56 78` 的前两个字节在 4 号文件，后两个字节在 0 号文件。下面只把后一帧放入目标时间窗。

```sh
./pcapx check samples/rotate --tcp --tz +08:00
./pcapx search samples/rotate --raw --hex 12345678 --count
./pcapx diagnose samples/rotate --at '2026-12-25 14:32:50' --tz +08:00 \
  --before 50ms --after 100ms --id 0x12345678 --report fault.html
./pcapx slice samples/rotate --at '2026-12-25 14:32:50+08:00' \
  --before 50ms --after 100ms --tcp-context -o smart.pcapng
./pcapx preserve samples/rotate --at '2026-12-25 14:32:50+08:00' \
  --before 200ms --after 200ms -o saved
```

预期逐帧搜索命中 0 次，重组命中 1 次，来源为 `test.pcap4` 第 1 帧文件偏移 96 和 `test.pcap0` 第 1 帧偏移 94。偏移从 0 开始。`smart.pcapng` 含窗内 1 帧、前 4 帧和后 1 帧。`saved/fault.pcapng` 仅含 200 毫秒前后窗口内的 2 帧。重复运行请换新输出名。

- `search` 和 `diagnose` 可直接传目录。`--id` 接受十进制和 `0x`，能放下时用 32 位，否则用 64 位。小数值但协议字段为 8 字节时指定 `--u64`。整数默认查大、小端，能用 `--endian be` 或 `le` 限定。另有 `--text`、`--hex`、`--patterns`、`--port` 和 `--ip`。
- 带时间窗的重组默认向两边各读 5 秒。`--context 0s` 可关闭。至少一个命中字节来自目标窗才计入，纯上下文不会误报。重叠时优先窗内版本，其次是读取顺序。`--raw` 只搜帧内可见的 TCP 载荷。遇到冲突请复核不同版本。已知序列缺口不会用零补齐或跨越。
- `slice --tcp-context` 保留全部窗内帧，并在扩展窗口中补同一连接代次的双向 TCP 帧。缺少握手或可识别的关闭边界时，四元组复用仍可能有歧义。统计和 ACK 结论只针对实际读取范围。诊断的 `tcp_ack.state=covers_end` 和比对的 `ack_covers=true` 表示看到累计 ACK 覆盖，不证明应用处理成功，也不能据此确定哪一次重传到达。
- `--report` 生成可离线打开的中文 HTML。报告可能包含 IP、查找值、原始路径和时间，按现场资料管理。`--limit` 默认显示前 100 条命中。`--count` 只需要计数时使用。原始帧与字节流的更多规则见 [README](README.md)。

## 4. 从日志批量提取小包

```sh
./pcapx batch samples/rotate --log samples/events.log --before 200ms --after 200ms -o cases
./pcapx batch /data/pcap --log errors.log --contains 'timeout' --tz +08:00 \
  --before 3s --after 1s --json
```

随包日志有 3 个时间点，合并到 2 个窗口。前两条各命中 2 帧，合并抓包只写 2 帧。第三条超出范围，正常提示 1 条未命中。`cases/manifest.json` 保存原行号、解析时间、归属窗口和命中数，不复制日志原文。仅在有命中时生成 `cases/faults.pcapng`。省略 `-o` 只查询。

使用 UTF-8 文本，每行最多 1 MiB。读取每行第一个形如 `2026-12-25 14:32:50,120` 或 `2026-12-25T06:32:50.120Z` 的时间。纯数字 Unix 时间单独占一行，避免误用请求 ID。忽略空行和以 `#` 开头的行。`--contains` 做字面筛选。选中行的时间解析失败默认终止，`--skip-unparsed` 可以跳过并在汇总中记录行号。重叠或相邻窗口合并读取，每个原事件独立计数。

## 5. 比较两端

```sh
./pcapx diff samples/pair/client.pcap samples/pair/server.pcapng --clock-from 10.0.0.1 --no-cache
```

`--clock-from` 填左侧抓包点本机的 IP。示例两边分段不同，18 字节相同，`[108,110)` 这 2 字节只在左端文件可见，右端有覆盖此区间的累计 ACK。不要仅据此判定网络丢包。

已知右端时钟快 3 毫秒。示例给出右减左的可能区间 `[2.4, 3.4] ms`。前提是偏移基本恒定、方向正确、发送端观测先于对应的接收端观测。在序列空间可对齐的共同载荷上，取反向时间差最大值作下界、正向时间差最小值作上界。保留原始时间和形成边界的源帧。缺少共同握手基准、手工配对、重复、冲突、截短或序号歧义会限制可用方向。`one_sided`、`insufficient`、`inconsistent` 均不给确定区间。

## 6. 预览哪些文件可复查

```sh
./pcapx cleanup samples/rotate --keep-from '2026-12-25 14:32:49+08:00' \
  --keep-to '2026-12-25 14:32:51+08:00'
```

样本的 5 个文件全部受保护。`cleanup` 只展示 `protect` 与 `review`、原因和复查文件总字节数。数字结尾的疑似轮转槽位、保留时间内的文件、最近改动（`--min-age` 默认 24 小时）、增长中、可见的打开文件、共享 inode、空文件、时间缺失、乱序、短抓和不完整尾部都受保护。出现读取错误时禁止给出复查建议并返回非零。Linux 对 `/proc` 的检查受权限和时序限制。`review` 仍需人工确认，不能据此认定文件已经关闭。

## 7. 如何判断结果能否采用

| 字段或提示 | 现场解释 |
| --- | --- |
| `coverage.status=bracketed` | 最早与最晚有效时间覆盖了请求两端，不能保证中间连续采集 |
| `start_outside`、`end_outside`、`both_edges_outside` | 一侧或两侧超出可见范围。`before_ns`、`after_ns` 是窗口两端超出的时长 |
| `disjoint`、`empty`、`not_requested` | 窗口与观测区间不交、无有效时间、未指定时间窗 |
| `GROWING` | 文件在读取期间增长。查询仅覆盖最初可见的长度，新数据需再次查询 |
| `INCOMPLETE_TAIL` | 末尾半条记录，可能在写入或已截断。优先稍后重查 |
| `MISSING_TIME` | 存在无有效时间戳的帧。程序不会为其猜测时间 |
| `OUT_OF_ORDER`、`SHORT_CAPTURE` | 文件内时间回退、捕获长度小于原始长度。逐帧按实际时间和捕获字节处理 |
| `changed during query` | 检测到覆盖、替换或目录变化。放弃本次结果，重查或先固定现场 |

`partial` 与窗口边界分开判断。时间汇总中 `partial=false` 仅说明未发现输入缺失，窗口仍可能越界。`--require-coverage` 要求输入可用且可见时间覆盖所求边界，无法保证从未丢帧。`slice` 等提取操作默认拒绝不完整输入。只接受已有完整帧后的半条记录可用 `--allow-tail`。`--allow-partial` 还可能跳过缺失时间、不可读或解析失败的文件，需逐一复核错误。`--allow-tail`、`--allow-partial` 和 `--require-coverage` 三者互斥。任何一次目录查询都不能替代文件系统一致性快照。

## 8. 缓存、资源与自动化调用

- 时间索引默认存入 `$XDG_CACHE_HOME/pcapx` 或 `$HOME/.cache/pcapx`，可设 `--cache-dir /path/to/cache`，或 `--no-cache` 禁止持久缓存。避免放在轮转目录。`preserve` 独立校验当前文件，不依赖历史时间索引。单文件 TCP 索引另见 [README](README.md)。
- 首次扫描记录头，约每 1 MiB 记录偏移、帧号与最小最大时间，不保存载荷。后续查询仍核对目录、文件身份、大小、修改及状态变更时间和首尾样本，仅重建变化文件。新时间索引使用带校验的 `time-v3-*.pxi`。遇到损坏或底层存储可能提供旧元数据时，使用 `--rebuild`。大目录有很多报错时间时，优先用 `batch` 分摊扫描开销。
- `--json` 输出逐行 JSON。先检查退出码和标准错误，再看各命令汇总的 `errors`、`partial` 和 `coverage`。`scanned` / `reused` 为重扫 / 复用文件数。`locate --candidates` 未复核帧数，`matches` 为 null。`selected_bytes` 指完整源文件总大小，`output_bytes` 为导出大小。19 位纳秒时间戳需用整数读取。
- 抓包原文、导出和临时文件均可能含业务数据。选择有权限控制的本地目录，操作完成后按内部规定保存。程序不监听网卡，不上传数据。

可复查[开发与验收计划](ROADMAP.md)、[本版 Linux 实测](VALIDATION-LINUX.md)和[0.3.0 历史数据](BENCHMARK-LINUX.md)。
