# pcapx

在本地按时间定位和裁剪轮转抓包、搜索 TCP 载荷、重组字节流、比对两个抓包点。只读未压缩 PCAP 和 PCAPNG 文件，运行时只需一个可执行文件，无需 Wireshark、Python 或抓包权限。

本项目采用 [MITNC-1.0（MIT + NO CLAUDE）](LICENSE)。许可包含对 Anthropic 及其他指定主体的限制。使用和再分发前请阅读完整条款。

## Linux x86_64 便携版

将 `pcapx-0.6.0-linux-x86_64.tar.gz` 解压后进入包目录。只运行程序时也可以单独复制其中的 `pcapx`。下列命令用随包的五个轮转样本演示时间筛选、跨文件定位、离线报告和现场保留。

```sh
./pcapx check samples/rotate --tcp --tz +08:00
./pcapx diagnose samples/rotate --at '2026-12-25 14:32:50+08:00' --before 50ms --after 100ms --id 0x12345678 --report fault.html
./pcapx preserve samples/rotate --at '2026-12-25 14:32:50+08:00' --before 200ms --after 200ms -o saved
./pcapx batch samples/rotate --log samples/events.log --before 200ms --after 200ms
```

预期一次重组命中，标记分布在 4 号和 0 号文件，`saved/fault.pcapng` 有两帧。日志第三个时间点在样本范围外。重复执行请换新输出名。详见[现场手册](LINUX.md)、[开发与验收计划](ROADMAP.md)和[0.6.0 Linux 实测](VALIDATION-LINUX.md)。Linux 和 macOS 源码构建均可运行时间命令。

## Windows 便携版

本版提供 Windows 构建说明，见 [Windows x64](#windows-x64)。将自行构建的便携包解压，双击 `pcapx.exe` 打开中文控制台。可参考[快速上手说明](WINDOWS.txt)和压缩包中的 `samples`。菜单模式只用临时索引。以命令行传参时沿用下文的缓存规则，PowerShell 中将 `./pcapx` 换成 `.\pcapx.exe` 即可。UTF-8 批量模式文件允许 BOM 和 CRLF 换行。

目标平台为 Windows 10 / 11 x64，使用系统自带的 [Universal CRT](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment?view=msvc-170)。程序没有代码签名。受管电脑需遵守本单位的执行和审核策略。

## 先选命令

以下示例在 `pcapx` 可执行文件所在目录运行。手头还没有抓包时，可直接运行[文末的小样本](#生成可复核的小样本)。

| 想回答的问题 | 命令 |
| --- | --- |
| 已知日志里的 ID，哪些帧包含它？ | `./pcapx search client.pcap --raw --u32 0x12345678` |
| 标记被 TCP 分片或重传影响了吗？ | `./pcapx search client.pcap --u32 0x12345678` |
| 哪些连接在访问 2049 端口？ | `./pcapx info client.pcap --port 2049` |
| 哪段没抓到，哪两帧的重叠内容不同？ | `./pcapx reassemble client.pcap --stream 0` |
| 两端分片数不同，字节是否一致？ | `./pcapx diff client.pcap server.pcapng --port 2049` |
| 需要多次查询同一文件？ | `./pcapx index client.pcap` 提前建索引，其他非 raw 命令也会自动建索引 |

**读结果时先看覆盖范围。** `frames` 是文件内从 1 开始的原始帧号，`stream` 是每份文件独立分配的连接编号，从 0 开始，与 Wireshark 的 `tcp.stream` 不保证相同。A 是按 IP、端口排序较小的一端，`a2b` 代表 A 发往 B。A 可能是服务端。

工具用扩展后的 TCP 序列号表示左闭右开区间 `[seq,end)`。例如 `[100,104)` 共 4 字节。中途抓包遇到回绕时，扩展序列号可能为负数或大于 2³²。取低 32 位可与 Wireshark 的 `tcp.seq_raw` 对照，注意 SYN 本身占一个序列号，且命中可在段内任意位置。

## 搜索原始载荷和重组数据

```sh
./pcapx search trace.pcapng --raw --hex '12:34:56:78' --stop-after 10
./pcapx search trace.pcapng --u32 0x12345678 --endian both --json
./pcapx search trace.pcapng --text 'Request-ID' --stream 3 --direction b2a
./pcapx search trace.pcapng --u64 0x0123456789abcdef --port 2049 --count
./pcapx search trace.pcapng --patterns ids.txt --count
```

- `--raw` 单遍扫描每帧实际可见的 TCP 载荷，无需 TCP 索引。语义接近 `tcp.payload contains`，不搜 TCP 头。重传保留，每次出现都计数，一帧内也可能有多个命中。目录或时间窗检索会先建或复用时间索引。
- 默认模式按已识别的连接代次和方向独立重组，可跨多个相邻 TCP 段命中。重叠位置取读取顺序最早的帧。指定日志时间窗时优先取窗内版本，同优先级按读取顺序决定。若 `conflict_bytes` 非零，用 `reassemble` 查看冲突，再用 `--raw` 核对其他版本。RST 后的新载荷以及同方向越过 FIN 的载荷单独处理并标出序号歧义，仍允许 FIN 之前的迟到重传和反向传输。
- `--hex`、`--text`、`--u32` 和 `--u64` 可以重复、混用。整数支持十进制及 `0x` 前缀。`--endian be` 表示大端，`le` 表示小端，默认 `both`。相同字节模式只搜一次，显示首次加入的标签。允许重叠命中，例如 `aaaa` 中的 `aa` 有 3 次。
- `--limit 100` 默认只列 100 条命中，仍统计全部。`--count` 输出各模式命中次数，包含零次。只想快速找前几次可用 `--raw --stop-after N`，此时 `partial=true` 表示未完成全量统计。重组搜索的输出顺序不保证按时间排序。
- `--ip`、`--port` 匹配任一端。`--from-ns`、`--to-ns` 用命中首字节来源帧的 Unix 纳秒时间做筛选，左闭右开。时间未知的帧无法通过时间筛选。
- `--json` 输出逐行独立 JSON，便于脚本处理。`hit.sources` 按字节流顺序列出每段的 `frame`、文件内从 0 开始的 `offset`、字节数 `bytes` 和 `time_ns`。乱序时帧号可以递减。可直接在 Wireshark 用 `frame.number in {2 3}` 复核相应帧。

`ids.txt` 每行一个模式，支持空行和整行注释。批量搜索会在一次扫描里匹配所有模式。单个模式最多 65,536 字节，去重后最多 25 万个模式、合计 16 MiB。

```text
# 来自日志的候选标识
u32:0x12345678
u64:8123456789
de ad be ef
text:Request-ID
```

字节命中只能证明这段内容存在。无协议头边界和请求生命周期证据时，不能据此判定特定业务请求已被响应。

## 重组与导出

```sh
./pcapx reassemble trace.pcapng --stream 0 --direction a2b --segments --json
./pcapx reassemble trace.pcapng --stream 0 --out-dir recovered
```

- `unique_bytes` 统计确实观察到的不同序列位置。`repeat_bytes` 与 `conflict_bytes` 分别统计后续观测相对最早观测相同、不同的重叠字节。二者按额外观测次数累计。三者相加等于该方向所有帧的已捕获 TCP 载荷总字节数。
- `gap_bytes` 只统计已知范围内的缺口，范围依据 SYN 之后的位置、数据段的声明长度和 FIN 位置。缺失握手、抓包窗口外的数据或仅从 ACK 推断的尾部不会被擅自补入。`truncated` 表示有多少段的可见载荷短于 IP/TCP 头给出的长度。
- `--segments` 列出每个选中片段的原始帧、字节偏移和序列区间。`--limit` 分别限制每个方向展示的缺口和冲突明细，不限制 `--segments` 或导出。`--out-dir` 把每段连续数据保存为 `stream-ID-方向-起始SEQ.bin`，遇缺口另起文件，不补零、不覆盖同名文件。导出文件含原始业务数据，请使用受控目录。
- `out_of_order_or_repeat` 是到达时起始序列号落后于此前最高末尾的载荷段数。镜像重复、乱序和重传都可能导致该值增加。工具不推测操作系统最终交付了哪个冲突版本。

## 双端比对

```sh
./pcapx diff client.pcap server.pcapng --json > diff.jsonl
./pcapx diff client.pcap server.pcapng --left-stream 7 --right-stream 12
```

先核对 `pairs`、`tuple_only`、`unpaired`、`unresolved_directions`，再看字节统计。自动配对使用双向四元组和双方观察到的 SYN 初始序列号（ISN）。双方必须能相互唯一指认，已知 ISN 不能冲突。无共同握手且两个文件中各只有一条候选时，`basis=tuple_only` 只是待复核的配对。存在四元组复用、缺失握手、NAT 或多个采集接口时，先从 `info`、共同报文与日志确认代次，必要时手工指定两边的 stream。若 NAT 导致左右 A/B 角色相反，可加 `--flip-right`。不处理改变 TCP 序列号的代理。

| 字段 | 可确认的事实 |
| --- | --- |
| `matched` | 两端在同一序列位置看到了相同的字节 |
| `different` | 同一位置两端选取的最早可见字节不同，先核对各自的 `overlap_conflicts` |
| `left_only` / `right_only` | 仅指定一侧可见，原因可能是采集窗口、截断、缺帧或传输异常 |
| `ack_covers` | 缺失侧文件中可对齐的最大反向累计 ACK 是否达到该区间末尾，`ack_frame` 指向该 ACK 的来源帧 |
| `unpaired` | 整条连接缺少可确认的对应关系，不计入字节合计 |
| `unresolved` | 序列空间不能唯一对齐，该方向不计入字节合计 |

差异按连续区间合并，`first_frame` 和 `last_frame` 分别对应区间首、尾字节来源。帧号之间可以夹着无关报文。`--limit` 默认每个方向最多展示 100 条差异，不影响汇总。双方都没抓到的位置不计入 `matched`。两边的缺口和截断需单独查看。

**单侧可见不能直接判定丢包。** `ack_covers=true` 仅表示文件中有相应累计 ACK 证据，不说明对端收到的是哪次发送，也不代表业务已处理。没有本方向序列基准，或没有可用的反向 ACK 时返回 `unknown`。工具不分析 SACK、TCP 校验和或应用层响应。

0.6.0 支持 `diff ... --clock-from 左侧本机IP`。在方向明确、两端有共同握手基准和双向可用载荷时，给出右端时钟减左端时钟的可能区间，保留两端原始时间。详见[现场手册](LINUX.md)。

### 中途抓包与多次回绕

同方向看到了相同 SYN 时用它作为共同起点。未看到共同 SYN 时，计算所有能让左右观测范围相交的 2³² 整数倍偏移。只有一个候选时标记 `single_overlap`，完全无交集时标记 `disjoint`，多个候选保留为 `unresolved`。用以下方式人工核对。

1. 在两份文件中搜索同一条足够长、有业务身份的唯一特征，核对连接、方向和邻近消息，避免用重复的零填充或循环数据。
2. 记下同一字节对应的扩展序列号 L 和 R。若 `(L - R) / 4294967296` 为整数 k，说明右侧序列号需加 k 个周期。再用另一条共同消息交叉验证。无法唯一确定时保留未决。
3. 例如 k 为 1，且左侧是 `a2b`，可执行下列命令。另一方向独立使用 `--b2a-wraps`。

```sh
./pcapx diff left.pcap right.pcap --left-stream 7 --right-stream 12 --direction a2b --a2b-wraps 1
```

单个文件内的序列号按最接近已知进度的 32 位值展开，要求相邻可观测进度或回退小于 2³¹ 字节。长时间漏采、无 SYN 的四元组复用或旧连接的迟到包可能破坏该前提。工具不能恢复未观测到的连接代次，`ambiguous_seq` 是风险提示，值为 false 也不能证明抓包完整。

## 文件、索引和资源

- 支持 PCAP 2.4 大小端、微秒和纳秒，PCAPNG 多 section、多 interface、EPB / SPB / 旧式 PB、时间精度与偏移。支持 Ethernet、多层 VLAN、Raw IP、IPv4、IPv6、NULL / LOOP、Linux SLL / SLL2。跳过真实 IP 分片、IPv6 超大报文、头部残缺和未知链路类型，并统计原因。单条 PCAP 记录或 PCAPNG 块的读取上限约为 64 MiB。压缩包要先解压。
- 单文件 TCP 命令默认在抓包旁生成 `文件名.pcapx`，适用于已停止写入的输入。只读目录可以指定 `--cache-dir /path/to/cache`。`--no-cache` 用系统临时目录，结束不保留索引。`--raw` 跳过 TCP 索引。目录或日志时间窗检索使用独立的目录时间缓存和临时 TCP 索引。0.6.0 识别到旧版 PCAPX02 TCP 索引会临时重建并保留旧文件。需要持久更新时使用 `index FILE --rebuild`。
- 索引记录每个含有效载荷的段，固定 44 字节，另加连接目录。它不复制业务载荷，也不为任意内容建立全文索引。重复搜索仍要读取选中方向的数据。排序默认用 64 MiB 缓冲，`--sort-mib 16` 可调低。外部归并时建议预留至少两份新索引的空间，重建时还要保留旧索引。连接表随连接代次数增长，极端重叠、模式集合和导出明细也会额外消耗资源。
- 索引以文件身份、大小、修改时间和状态变更时间判断失效。目录和所读方向的记录有校验和。索引来自本机可信抓包时按需复用。检测到过期、损坏时使用 `--rebuild`，成功后原子替换同格式索引。与源文件无关的同名文件会被拒绝覆盖。
- 正常完成返回 0，包括零命中或发现差异。错误信息写入标准错误，退出码非零时请丢弃本次输出，包括已写出的部分文件。批处理应检查退出码、`partial`、跳过的帧、未配对连接、未决方向和采集窗口。

## 生成可复核的小样本

源码目录内运行。两个样本包含相同的 16 MiB 载荷，分片方式不同，已知标记每 64 KiB 一次。脚本只生成离线数据，不发包。请使用尚不存在的文件名。

```sh
python3 scripts/bench_capture.py left.pcap --mib 16 --segment 1460
python3 scripts/bench_capture.py right.pcap --mib 16 --segment 8192
./pcapx search left.pcap --hex feedfacecafef00d --raw --count
./pcapx search left.pcap --hex feedfacecafef00d --count
./pcapx diff left.pcap right.pcap
```

第一条搜索会漏掉跨帧标记，第二条应命中 256 次。比对应得到 `matched=16777216`，两个单侧计数和内容差异都为 0。更多数据见[验证记录](BENCHMARK.md)。

## 编译和测试

### macOS 和 Linux

使用 Rust 1.88 或更高版本的 64 位 macOS / Linux 环境。在项目根目录执行以下命令。测试使用 Python 3.9+ 标准库。若系统提供 `tshark`，还会交叉核对原始帧号。

```sh
cargo build --release --locked
./target/release/pcapx --help
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

从 macOS 交叉编译 Linux x86-64 静态版可使用 Rust 自带的链接器。

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld cargo build --release --locked --target x86_64-unknown-linux-musl --features blake3/pure
python3 scripts/package_linux.py
```

打包生成 Linux x86_64 静态版和独立源码包，各附 SHA-256 校验文件。完整轮转回归在 Linux 上使用 tcpdump 和 TShark 读取合成文件。只做现场筛选无需安装这两者。

### Windows x64

制作便携包时，在具有 [LLVM-MinGW](https://github.com/mstorsjo/llvm-mingw) 的构建机上将工具链的 `bin` 目录加入 PATH。下列命令使用 POSIX shell。只运行程序时无需安装构建环境。

```sh
rustup target add x86_64-pc-windows-gnullvm
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=x86_64-w64-mingw32-clang
export CC_x86_64_pc_windows_gnullvm=x86_64-w64-mingw32-clang
export AR_x86_64_pc_windows_gnullvm=llvm-ar
cargo build --locked --release --target x86_64-pc-windows-gnullvm
python3 scripts/package_windows.py
```

打包脚本生成可执行文件、中文快速上手说明、合成样本和第三方许可组成的 ZIP，以及独立 SHA-256 校验文件。若需在有 Python 3.9+ 的 Windows 测试机上回归，可在源码根目录的 PowerShell 中执行以下命令，将程序路径改为实际位置。

```powershell
$env:PCAPX = (Resolve-Path ".\pcapx.exe").Path
python -m unittest discover -s tests -v
```
