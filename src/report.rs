//! A standalone human-readable view of exactly the same diagnostic records
//! emitted by the CLI. Buffer detail on disk and publish only after validation.
use crate::{Output, index::Options, search::Search, time::clock};
use anyhow::{Context, Result, ensure};
use clap::Args;
use jiff::tz::TimeZone;
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufWriter, Seek, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Args)]
pub struct Diagnose {
    #[command(flatten)]
    search: Search,
    /// Save a standalone Chinese HTML report in a new file
    #[arg(long, value_name = "FILE.html")]
    report: Option<PathBuf>,
}
impl Diagnose {
    pub fn run(&self, opts: &Options, out: &mut Output) -> Result<()> {
        if let Some(path) = &self.report {
            ensure!(
                !path.try_exists()?,
                "refusing to overwrite {}",
                path.display()
            );
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            out.report = Some(Report {
                details: BufWriter::new(tempfile::tempfile_in(parent)?),
                temp: NamedTempFile::new_in(parent)?,
                tz: self.search.timed.zone()?,
                set: Value::Null,
                capture: Value::Null,
                summary: Value::Null,
                selection: Value::Null,
                covered: 0,
                cross_file: 0,
                directions: 0,
                affected: 0,
            });
        }
        self.search.run(opts, out, true)?;
        if let (Some(report), Some(path)) = (out.report.take(), &self.report) {
            report.publish(&self.search.file, path)?;
        }
        Ok(())
    }
}

pub struct Report {
    details: BufWriter<File>,
    temp: NamedTempFile,
    tz: TimeZone,
    set: Value,
    capture: Value,
    summary: Value,
    selection: Value,
    covered: u64,
    cross_file: u64,
    directions: u64,
    affected: u64,
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn text(v: &Value) -> String {
    escape(v.as_str().unwrap_or("—"))
}
fn stamp(tz: &TimeZone, v: &Value) -> String {
    v.as_i64()
        .map_or_else(|| "未知".into(), |ns| clock::display(tz, ns))
}

impl Report {
    pub fn record(&mut self, kind: &str, v: &Value) -> Result<()> {
        let out = &mut self.details;
        match kind {
            "capture" => self.capture = v["stats"].clone(),
            "capture_set" => self.set = v.clone(),
            "search_summary" => self.summary = v.clone(),
            "diagnosis_summary" => self.selection = v.clone(),
            "hit" => {
                let parts = v["sources"].as_array().context("missing source records")?;
                let split = parts.iter().any(|p| p["path"] != parts[0]["path"]);
                self.cross_file += u64::from(split);
                writeln!(
                    out,
                    r#"<article><div class="top"><h3>连接 {} · {} → {}</h3><span class="tag">{}</span></div>
                <p><code>{}</code>　SEQ [{}, {})　窗口外补入 {} 字节</p>
                <div class="wide"><table><thead><tr><th>来源文件</th><th>帧号</th><th>字节偏移</th><th>长度</th><th>抓包时间</th><th>范围</th></tr></thead><tbody>"#,
                    v["stream"],
                    text(&v["src"]),
                    text(&v["dst"]),
                    if split {
                        "跨文件"
                    } else if parts.len() > 1 {
                        "跨片段"
                    } else {
                        "单帧"
                    },
                    text(&v["pattern"]),
                    v["seq"],
                    v["end"],
                    v["context_bytes"]
                )?;
                for p in parts {
                    writeln!(
                        out,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        text(&p["path"]),
                        p["frame"],
                        p["offset"],
                        p["bytes"],
                        stamp(&self.tz, &p["time_ns"]),
                        if p["context"] == true {
                            "上下文"
                        } else {
                            "匹配帧"
                        }
                    )?;
                }
                let ack = &v["tcp_ack"];
                let state = match ack["state"].as_str() {
                    Some("covers_end") => {
                        self.covered += 1;
                        "观察到的累计 ACK 已覆盖命中末端"
                    }
                    Some("below_end") => "观察到的累计 ACK 尚未覆盖命中末端",
                    Some("ambiguous") => "序号有歧义，无法判定 ACK 覆盖范围",
                    _ => "未观察到可用的累计 ACK",
                };
                write!(out, "</tbody></table></div><p class=\"ack\">{state}")?;
                if ack["source"].is_object() {
                    write!(
                        out,
                        " · ACK {} · {} 第 {} 帧",
                        ack["max"],
                        text(&ack["source"]["path"]),
                        ack["source"]["frame"]
                    )?;
                }
                writeln!(out, "</p></article>")?;
            }
            "stream_diagnosis" => {
                let m = &v["metrics"];
                self.directions += 1;
                let warning = m["gaps"] != 0
                    || m["conflict_bytes"] != 0
                    || v["truncated"] != 0
                    || v["ambiguous_seq"] == true;
                self.affected += u64::from(warning);
                writeln!(
                    out,
                    r#"<aside class="{}"><b>连接 {} · {} → {}</b>　命中 {} 次，缺口 {} 处（{} 字节），重复 {} 字节，冲突 {} 字节，截短 {} 段。{}{}</aside>"#,
                    if warning { "warning" } else { "metrics" },
                    v["stream"],
                    text(&v["src"]),
                    text(&v["dst"]),
                    v["matches"],
                    m["gaps"],
                    m["gap_bytes"],
                    m["repeat_bytes"],
                    m["conflict_bytes"],
                    v["truncated"],
                    if v["syn_observed"] == true {
                        ""
                    } else {
                        "未观察到本方向的 SYN。"
                    },
                    if v["ambiguous_seq"] == true {
                        "序号有歧义。"
                    } else {
                        ""
                    }
                )?;
            }
            "pattern" => writeln!(
                out,
                "<p><code>{}</code>　命中 {} 次</p>",
                text(&v["pattern"]),
                v["matches"]
            )?,
            _ => {}
        }
        Ok(())
    }

    fn publish(mut self, input: &Path, path: &Path) -> Result<()> {
        let s = &self.summary;
        let set = &self.set;
        let matches = s["matches"].as_u64().context("missing search totals")?;
        let shown = s["shown"].as_u64().context("missing detail count")?;
        let outside = set["coverage"]["outside"] == true;
        let partial = s["partial"] == true;
        let skipped = [
            "ip_fragments",
            "unsupported_link",
            "short_headers",
            "invalid_headers",
            "jumbo",
        ]
        .iter()
        .filter_map(|k| self.capture[k].as_u64())
        .sum::<u64>();
        let mut out = BufWriter::new(self.temp.as_file_mut());
        out.write_all(HEAD.as_bytes())?;
        let title = if matches == 0 {
            "可见 TCP 数据中未命中"
        } else if self.affected != 0 {
            "找到匹配，需复核流完整性"
        } else {
            "已定位匹配的 TCP 载荷"
        };
        writeln!(
            out,
            r#"<header><span>PCAPX {}　/　离线诊断</span><h1>{title}</h1><p>{}</p></header>"#,
            env!("CARGO_PKG_VERSION"),
            escape(&input.to_string_lossy())
        )?;
        if let Some(patterns) = self.selection["patterns"].as_array() {
            write!(out, "<p><b>检索特征</b>　")?;
            for p in patterns {
                write!(
                    out,
                    "<code>{}</code> × {}　",
                    text(&p["pattern"]),
                    p["matches"]
                )?;
            }
            if self.selection["total_patterns"]
                .as_u64()
                .is_some_and(|n| n > patterns.len() as u64)
            {
                write!(
                    out,
                    "仅列前 {} 项，共 {} 项",
                    patterns.len(),
                    self.selection["total_patterns"]
                )?;
            }
            writeln!(out, "</p>")?;
        }
        for (label, key) in [
            ("地址", "ip"),
            ("端口", "port"),
            ("连接", "stream"),
            ("方向", "direction"),
            ("首字节起点（ns）", "first_byte_from_ns"),
            ("首字节终点（ns）", "first_byte_to_ns"),
        ] {
            let v = &self.selection[key];
            if !v.is_null() {
                write!(out, "<span>{label} {}　</span>", escape(&v.to_string()))?;
            }
        }
        if set["window"].is_object() {
            for (name, key) in [("目标时间", "window"), ("含上下文", "read_window")] {
                writeln!(
                    out,
                    "<p><b>{name}</b>　[{}，{})</p>",
                    stamp(&self.tz, &set[key]["from_ns"]),
                    stamp(&self.tz, &set[key]["to_ns"])
                )?;
            }
        }
        if !set.is_null() {
            writeln!(
                out,
                "<p><b>可见时间</b>　{} 至 {}　·　{} 个文件，{} 个候选，{} 个增长中</p>",
                stamp(&self.tz, &set["observed"]["min_ns"]),
                stamp(&self.tz, &set["observed"]["max_ns"]),
                set["files"],
                set["candidates"],
                set["growing"]
            )?;
        }
        writeln!(
            out,
            r#"<div class="stats"><div>总命中<b>{matches}</b></div><div>涉及的连接方向<b>{}</b></div><div>跨文件命中（已显示）<b>{}</b></div><div>ACK 覆盖（已显示）<b>{}</b></div></div>"#,
            self.directions, self.cross_file, self.covered
        )?;
        if outside
            || partial
            || skipped > 0
            || self.affected > 0
            || self.capture["truncated_payloads"] != 0
            || s["gaps"] != 0
            || s["conflict_bytes"] != 0
        {
            writeln!(
                out,
                r#"<aside class="warning"><b>复核提示</b>　{}{}跳过 {} 帧，载荷截短 {} 段。所查方向共 {} 处序号缺口、{} 个冲突字节。请结合原始抓包判断。</aside>"#,
                if outside {
                    "目标时间超出可见范围。"
                } else {
                    ""
                },
                if partial {
                    "存在不完整输入。"
                } else {
                    ""
                },
                skipped,
                self.capture["truncated_payloads"],
                s["gaps"],
                s["conflict_bytes"]
            )?;
        }
        writeln!(
            out,
            "<h2>命中与连接证据</h2><p>显示 {shown} / {matches} 条命中。帧号从 1 开始，偏移从 0 开始。重复和缺口按已读取的连接方向统计。</p>"
        )?;
        if matches == 0 {
            writeln!(
                out,
                "<p>可检查日志时区、ID 的进制和字节序，或扩大时间及上下文范围后复查。</p>"
            )?;
        }
        self.details.flush()?;
        self.details.get_mut().rewind()?;
        io::copy(self.details.get_mut(), &mut out)?;
        out.write_all(FOOT.as_bytes())?;
        out.flush()?;
        drop(out);
        self.temp
            .persist_noclobber(path)
            .with_context(|| format!("publishing {} without overwriting", path.display()))?;
        Ok(())
    }
}

const HEAD: &str = r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PCAPX · TCP 诊断报告</title><style>
*{box-sizing:border-box}body{margin:auto;padding:32px 5%;max-width:1240px;background:#f5f7fa;color:#163044;font:15px/1.65 system-ui,"Microsoft YaHei",sans-serif;overflow-wrap:anywhere}
header{color:white;background:#113650;padding:24px 30px;margin-bottom:22px;border-left:7px solid #18bea8}
header span{font-weight:bold;color:#78ecda;letter-spacing:.1em}h1{font-size:clamp(22px,4vw,32px);margin:6px 0}header p,p{margin:6px 0}h2{font-size:20px;margin:25px 0 0}h3{margin:0;font-size:17px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:22px 0}.stats div,article{background:white;border:1px solid #d9e2e9;border-radius:8px;padding:15px 20px}
.stats b{display:block;font-size:26px;color:#006e65}.stats div{color:#4a6376}article{margin:16px 0}article p{font-size:14px}code{font:14px ui-monospace,Consolas,monospace;background:#eaf3fa;padding:3px 6px}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px}.tag{border-radius:5px;color:#006455;background:#dff7f3;padding:2px 9px;white-space:nowrap}
.wide{overflow-x:auto}table{font-size:13px;border-collapse:collapse;margin:12px 0;min-width:730px;width:100%;font-variant-numeric:tabular-nums}
th{text-align:left;background:#eef3f7}td,th{padding:9px;border-bottom:1px solid #dfe6eb}td:not(:first-child),th{white-space:nowrap}
.ack{color:#006455}aside{padding:13px 18px;margin:12px 0;font-size:14px;border-left:4px solid;background:#e7f1f7;color:#295570}
.warning{background:#fff3dc;color:#884402}footer{border-top:1px solid #d5dfe8;margin-top:32px;padding-top:15px;color:#4e6577;font-size:13px}
@media(max-width:650px){.stats{grid-template-columns:repeat(2,1fr)}body{padding:16px}header{padding:16px}}
@media print{body{background:white;color:#111;padding:0;font-size:11pt}article,aside{break-inside:avoid}header{background:white;color:#113650}.wide{overflow:visible}table{min-width:0;font-size:8pt}td,th{padding:3px}}
</style></head><body>"#;

const FOOT: &str = r#"<footer>TCP ACK 只说明观察到了传输层确认，不能证明应用已处理数据。序号缺口和未命中均不能单独证明网络丢包。报告包含文件路径、地址和检索特征，请按抓包资料的要求保管。</footer></body></html>"#;
