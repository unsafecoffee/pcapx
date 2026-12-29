# pcapx 0.2.0 验证记录

2026-12-25 在本机 Apple M6、16 GiB 内存、macOS arm64、Rust 1.101.0 release 构建上测试。文件均为脚本生成的离线样本，没有使用生产抓包，也没有连接实验机。

## 大抓包

两份文件承载相同的 10 GiB TCP 数据。左侧每段最多 1,460 字节，文件 11,252,226,124 字节、7,354,398 帧；右侧每段最多 8,192 字节，文件 10,829,168,734 字节、1,310,721 帧。两端都含 SYN，初始序列号接近回绕点。索引体积分别为 323,594,633 和 57,672,845 字节。

按表中顺序运行三轮。每个单元格是独立进程的墙钟秒数，取自 `/usr/bin/time -l`。内存为三轮最大 RSS。首轮另有模拟器回归运行，后两轮顺序执行，均未主动清空操作系统缓存。不同存储、缓存状态、协议分布、重叠密度及并发流数会影响耗时。

| 任务 | 第 1 轮 | 第 2 轮 | 第 3 轮 | 中位数 | 峰值 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 左侧逐包单模式搜索，不建索引 | 6.76 | 3.43 | 3.28 | 3.43 | 4.6 |
| 左侧重建索引 | 7.43 | 4.50 | 4.32 | 4.50 | 69.7 |
| 左侧重组搜索，已有索引 | 7.81 | 3.52 | 3.61 | 3.61 | 5.0 |
| 左侧批量搜索 10,000 个模式，已有索引 | 8.07 | 3.98 | 3.87 | 3.98 | 8.3 |
| 左侧重组统计，无导出，已有索引 | 0.35 | 0.33 | 0.33 | 0.33 | 2.8 |
| 右侧建索引 | 7.16 | 3.36 | 3.42 | 3.42 | 69.4 |
| 两端逐字节比对，已有索引 | 14.95 | 6.81 | 6.88 | 6.88 | 6.9 |
| 64 条交错连接，每侧 1 GiB，含两端建索引 | 1.95 | 1.15 | 1.14 | 1.15 | 59.6 |
| 同一组 64 条连接，已有索引 | 0.41 | 0.42 | 0.40 | 0.41 | 13.9 |

首次重组搜索或比对需要额外计算对应的建索引时间。无重叠且不导出时，重组统计只需要读取段索引，不能把该行当成内容扫描时间。

- 标记 `feedfacecafef00d` 每 65,536 字节出现一次，起始偏移为 1,456。独立按分段位置计算，163,840 次出现中有 449 次跨段。逐帧命中 163,391 次，重组命中 163,840 次。批量扫描使用同一标记加 9,999 个未出现的 8 字节模式，三轮总数一致。
- 10 GiB 比对三轮均匹配 10,737,418,240 字节，左右单侧可见、内容不同和未决方向均为零。64 连接样本三轮均配对 64 条，匹配 1,073,741,824 字节，无差异。
- 另在 281,305,960 字节样本上用 TShark 4.6.9 的 `tcp.payload contains fe:ed:fa:ce:ca:fe:f0:0d` 过滤，4,084 个帧号与逐包搜索逐一相同。以 Wireshark 的 `editcap` 转成 PCAPNG 后复核帧号不变，两种文件逐字节比对匹配 268,435,456 字节。

## 复现

在有约 26 GiB 可用空间的空目录生成下列样本，替换脚本和二进制的相对路径。生成器不计算 IP/TCP 校验和，只用于验证离线解析。

```sh
python3 scripts/bench_capture.py left.pcap --mib 10240 --segment 1460
python3 scripts/bench_capture.py right.pcap --mib 10240 --segment 8192
python3 scripts/bench_capture.py a.pcap --mib 1024 --flows 64 --segment 1460
python3 scripts/bench_capture.py b.pcap --mib 1024 --flows 64 --segment 8192
python3 -c 'print("feedfacecafef00d"); print(*(f"{i+567800000:016x}" for i in range(9999)), sep="\n")' > ids.txt

./pcapx search left.pcap --raw --hex feedfacecafef00d --count
./pcapx index left.pcap --rebuild
./pcapx search left.pcap --hex feedfacecafef00d --count
./pcapx search left.pcap --patterns ids.txt --limit 0
./pcapx reassemble left.pcap
./pcapx index right.pcap --rebuild
./pcapx diff left.pcap right.pcap
./pcapx diff a.pcap b.pcap --rebuild
./pcapx diff a.pcap b.pcap
```

## 正确性和平台

- macOS 原生 debug 和 release 均通过 2 项 Rust 单元测试和 18 项端到端用例。Rust 格式、Clippy 严格检查和 Python Ruff 检查通过。
- 回归覆盖大小端、PCAPNG 多接口与时间精度、IPv6 扩展头、VLAN、Linux cooked capture、截断、重叠冲突、序列号回绕、四元组复用、异常索引、归并排序与用户指定的流配对。随机样本的 141 条连接以独立的逐字节模型核对。
- Linux x86-64 musl 静态版在 macOS 上使用 [Blink](https://github.com/jart/blink) 1.1.0 用户态模拟运行同一批 18 项端到端用例，全部通过。未在原生 Linux 主机上测性能。可在目标机设置 `PCAPX=/path/to/pcapx` 后执行 `python3 -m unittest discover -s tests -v`。缺少 TShark 时，其交叉核对用例会跳过。

## 0.2.1 Windows 便携版补验

2026-12-25 使用 Rust 1.101.0 和 LLVM-MinGW 20261215 交叉编译。检查 Windows x64 控制台程序的 PE 导入表，仅引用系统 DLL 和系统 API 集。没有第三方运行库 DLL、安装器或启动脚本。ZIP 内的程序与被测构建产物 SHA-256 一致。

- 将最终 ZIP 解压到含中文和空格的目录，使用 Wine 11.0 运行其中的 EXE，通过 19 项公共回归和 1 项 Windows 专有菜单回归。覆盖中文路径、双引号、空格、文件名含 &、UTF-8 BOM、CRLF、同名不同目录的外置索引、保留文件大小和修改时间的文件替换，以及全部菜单操作。
- 使用两份合成抓包，文件大小分别为 4,782,196,176 和 4,602,396,766 字节。逐帧命中 69,441 次，重组命中 69,632 次。使用 16 MiB 排序缓冲和独立索引目录后，比对 4,563,402,752 字节，全部相同，未配对和未决方向均为零。
- 压缩包自带的两份小样本已用 TShark 核对 IP 和 TCP 校验和。菜单复核结果为客户端跨帧命中 1 次、双端相同 18 字节、仅左侧可见 2 字节、右侧第 6 帧的累计 ACK 覆盖该区间。
- macOS 原生通过 2 项 Rust 单元测试和 19 项公共回归。Linux x86-64 交叉构建通过，在 Blink 下通过 19 项公共回归。
- 未在原生 Windows 或单位受管终端验证。兼容环境下的结果不能用于推断内网执行策略或原生性能。程序未签名。
