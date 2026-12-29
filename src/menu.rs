//! Windows console launched without arguments, including by Explorer.
//! Build argv directly so pasted paths are never interpreted by a shell.
use crate::{Cli, execute};
use anyhow::Result;
use clap::Parser;
use std::io::{self, Write};

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}  ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_owned())
}

fn path(label: &str) -> io::Result<String> {
    let s = prompt(label)?;
    for quote in ['"', '\''] {
        if let Some(p) = s.strip_prefix(quote).and_then(|v| v.strip_suffix(quote)) {
            return Ok(p.to_owned());
        }
    }
    Ok(s)
}

fn action(choice: &str) -> Result<()> {
    let command = match choice {
        "1" | "2" => "search",
        "3" => "info",
        "4" => "reassemble",
        "5" => "diff",
        _ => {
            println!("请输入 0 到 5 之间的数字。");
            return Ok(());
        }
    };
    let mut args = vec![
        "pcapx".to_owned(),
        command.to_owned(),
        "--no-cache".to_owned(),
    ];
    let first = path(if choice == "5" {
        "左侧抓包路径"
    } else {
        "抓包路径"
    })?;
    if first.is_empty() {
        return Ok(());
    }
    let mut files = vec![first];
    match choice {
        "1" | "2" => {
            if choice == "1" {
                args.push("--raw".into())
            }
            println!("示例  12:34:56:78    u32:0x12345678    u64:123456789    text:hello");
            let pattern = prompt("输入要查找的内容")?;
            if pattern.is_empty() {
                return Ok(());
            }
            let (kind, value) = pattern
                .split_once(':')
                .filter(|(kind, _)| matches!(*kind, "text" | "u32" | "u64" | "hex"))
                .unwrap_or(("hex", &pattern));
            args.push(format!("--{kind}={value}"));
        }
        "4" => {
            let stream = prompt("连接编号（回车检查全部）")?;
            if !stream.is_empty() {
                args.push(format!("--stream={stream}"))
            }
            let dest = path("导出目录（回车只看统计）")?;
            if !dest.is_empty() {
                args.push(format!("--out-dir={dest}"))
            }
        }
        "5" => {
            let right = path("右侧抓包路径")?;
            if right.is_empty() {
                return Ok(());
            }
            files.push(right)
        }
        _ => {}
    }
    args.push("--".into());
    args.extend(files);
    let cli = Cli::try_parse_from(args)?;
    println!("正在处理，请稍候…");
    execute(cli)?;
    match choice {
        "1" | "2" => println!("matches 是命中总数，frames 是原始帧号。默认最多列出 100 条。"),
        "3" => println!("stream 是连接编号。A 和 B 按地址和端口排序。"),
        "4" => println!("GAP 是观测缺口，CONFLICT 是重叠内容冲突。"),
        "5" => println!(
            "matched 是相同字节数，different 是内容不同的字节数。\nleft_only 和 right_only 表示单侧可见，不能直接判定丢包。"
        ),
        _ => {}
    }
    Ok(())
}

pub fn run() -> Result<()> {
    println!(
        "pcapx {}    TCP 抓包分析 · Windows 便携版",
        env!("CARGO_PKG_VERSION")
    );
    println!("粘贴 PCAP 或 PCAPNG 路径，支持中文、空格和双引号。路径留空可返回。");
    println!("菜单模式只使用临时索引。需要保留索引时请使用命令行。");
    loop {
        println!("\n  1  逐包快搜（保留重传）     2  重组搜索（跨帧去重）");
        println!("  3  查看 TCP 连接            4  重组检查与导出");
        println!("  5  双端抓包比对             0  退出\n");
        let choice = prompt("请选择")?;
        if choice.is_empty() || choice == "0" {
            return Ok(());
        }
        if let Err(e) = action(&choice) {
            eprintln!("处理失败，请核对路径和参数。\n{e:#}");
        }
    }
}
