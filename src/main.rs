//! pcapx — offline TCP capture diagnostics.
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use flow::{DIR, Flow};
use index::Index;
use serde_json::{Value, json};
use std::{
    fmt::Arguments,
    fs,
    io::{self, BufWriter, Write},
    net::IpAddr,
    path::PathBuf,
    process::ExitCode,
};
use stream::{Payload, Track};

mod capture;
mod diff;
mod file_io;
mod flow;
mod index;
#[cfg(windows)]
mod menu;
mod packet;
#[cfg(unix)]
mod report;
mod search;
mod stream;
#[cfg(unix)]
mod time;

#[derive(Parser)]
#[command(
    version,
    about,
    after_help = "Streams start at 0. A is the smaller endpoint (IP, port). SEQ ranges are half-open.\nTCP commands use FILE.pcapx by default. Raw search never needs an index."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    #[command(flatten)]
    index: index::Options,
    /// Write one JSON object per line (NDJSON)
    #[arg(long, global = true)]
    json: bool,
}
#[derive(Subcommand)]
enum Command {
    /// Order capture files by the minimum and maximum packet timestamps
    #[cfg(unix)]
    Timeline(time::Input),
    /// Audit capture quality, observed time boundaries and gaps between file spans
    #[cfg(unix)]
    Check(time::Check),
    /// Save already visible data before waiting for the end of a fault window
    #[cfg(unix)]
    Preserve(time::Preserve),
    /// Query log timestamps in a single pass and optionally export their union
    #[cfg(unix)]
    Batch(time::Batch),
    /// Preview files outside a protected time window (never deletes or moves files)
    #[cfg(unix)]
    Cleanup(time::Cleanup),
    /// Find files containing packets in a half-open time window
    #[cfg(unix)]
    Locate(time::Locate),
    /// Extract every frame in a time window to a new PCAPNG file
    #[cfg(unix)]
    Slice(time::Slice),
    /// Build or inspect the persistent TCP index
    Index { file: PathBuf },
    /// Show capture statistics and TCP connections
    #[command(visible_alias = "flows")]
    Info {
        file: PathBuf,
        #[command(flatten)]
        filter: Filter,
    },
    /// Search reassembled bytes, or use --raw to scan individual TCP payloads
    Search(search::Search),
    /// Locate an ID and report source frames, stream integrity and observed TCP ACKs
    #[cfg(unix)]
    Diagnose(report::Diagnose),
    /// Report gaps, retransmitted bytes and conflicts, optionally export streams
    #[command(visible_alias = "stream")]
    Reassemble(Reassemble),
    /// Compare TCP payload ranges from two observation points
    Diff(diff::Diff),
}

#[derive(Clone, Copy, ValueEnum)]
enum Direction {
    A2b,
    B2a,
}
#[derive(Args, Default)]
struct Filter {
    /// Limit to one pcapx stream ID, starting at zero
    #[arg(long)]
    stream: Option<usize>,
    /// Match either TCP port
    #[arg(long)]
    port: Option<u16>,
    /// Match either IP address
    #[arg(long)]
    ip: Option<IpAddr>,
    /// A is the smaller (IP, port). For info, require packets in this direction
    #[arg(long, value_enum)]
    direction: Option<Direction>,
}
impl Filter {
    fn flow(&self, f: &Flow) -> bool {
        self.stream.is_none_or(|v| v == f.id)
            && self
                .port
                .is_none_or(|p| f.endpoints.iter().any(|a| a.port() == p))
            && self
                .ip
                .is_none_or(|ip| f.endpoints.iter().any(|a| a.ip() == ip))
    }
    fn dir(&self, d: usize) -> bool {
        self.direction.is_none_or(|v| v as usize == d)
    }
    fn check(&self, n: usize) -> Result<()> {
        if let Some(id) = self.stream {
            ensure!(
                id < n,
                "stream {id} does not exist ({n} streams in capture)"
            )
        }
        Ok(())
    }
}

struct Output {
    json: bool,
    writer: BufWriter<io::Stdout>,
    pending: Option<BufWriter<tempfile::SpooledTempFile>>,
    #[cfg(unix)]
    report: Option<report::Report>,
}
impl Output {
    fn row(&mut self, kind: &str, mut value: Value, plain: Arguments<'_>) -> Result<()> {
        #[cfg(unix)]
        if let Some(report) = &mut self.report {
            report.record(kind, &value)?;
        }
        let writer: &mut dyn Write = match &mut self.pending {
            Some(buffer) => buffer,
            None => &mut self.writer,
        };
        if self.json {
            value["type"] = json!(kind);
            serde_json::to_writer(&mut *writer, &value)?;
            writeln!(writer)?;
        } else {
            writeln!(writer, "{plain}")?;
        }
        Ok(())
    }
    fn finish(mut self) -> Result<()> {
        if let Some(buffer) = self.pending {
            use std::io::Seek;
            let mut checked = buffer.into_inner().map_err(|e| e.into_error())?;
            checked.rewind()?;
            io::copy(&mut checked, &mut self.writer)?;
        }
        self.writer.flush()?;
        Ok(())
    }
    fn capture(
        &mut self,
        label: &str,
        s: &capture::Stats,
        count: usize,
        path: Option<&std::path::Path>,
        reused: bool,
    ) -> Result<()> {
        let cache = match path {
            Some(p) => format!(
                " index={} ({})",
                p.display(),
                if reused { "reused" } else { "built" }
            ),
            None => String::new(),
        };
        self.row("capture",json!({"label":label,"stats":s,"streams":count,"index":path.map(|p|p.to_string_lossy()),"reused":reused}),
            format_args!("{label} {} frames={} tcp={} streams={count} payload_bytes={} truncated={} skipped={}{}",
                s.format,s.frames,s.tcp,s.payload_bytes,s.truncated_payloads,s.skipped(),cache))?;
        if s.skipped() > 0 {
            eprintln!(
                "{label}: skipped frames: fragments={} unknown_link={} short_headers={} invalid_headers={} jumbo={}",
                s.ip_fragments, s.unsupported_link, s.short_headers, s.invalid_headers, s.jumbo
            );
        }
        Ok(())
    }
    fn index(&mut self, label: &str, idx: &Index) -> Result<()> {
        self.capture(
            label,
            idx.stats(),
            idx.flows().len(),
            idx.path.as_deref(),
            idx.reused,
        )
    }
    fn flow(&mut self, f: &Flow) -> Result<()> {
        let [a, b] = &f.sides;
        let isn = |s: Option<u32>| s.map_or_else(|| "-".to_owned(), |v| v.to_string());
        self.row(
            "flow",
            json!(f),
            format_args!(
                "stream={} A={} B={} frames={}..{} bytes(a2b/b2a)={}/{} ISN={}/{} FIN={}/{} RST={}",
                f.id,
                f.endpoints[0],
                f.endpoints[1],
                f.first_frame,
                f.last_frame,
                a.captured,
                b.captured,
                isn(a.isn),
                isn(b.isn),
                a.fin.is_some(),
                b.fin.is_some(),
                f.rst
            ),
        )
    }
}

#[derive(Args)]
struct Reassemble {
    file: PathBuf,
    #[command(flatten)]
    filter: Filter,
    /// Export one binary file per contiguous observed run; never fill holes
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Also emit each selected source slice with frame, timestamp and file offset
    #[arg(long)]
    segments: bool,
    /// Maximum gap and conflict details per direction (totals are always complete)
    #[arg(long, default_value_t = 100)]
    limit: usize,
}

impl Reassemble {
    fn run(&self, opts: &index::Options, out: &mut Output) -> Result<()> {
        let idx = Index::open(&self.file, opts)?;
        self.filter.check(idx.flows().len())?;
        out.index("input", &idx)?;
        if let Some(dir) = &self.out_dir {
            fs::create_dir_all(dir)?
        }
        let mut data = Payload::new(&idx.source)?;
        for flow in idx.flows().iter().filter(|f| self.filter.flow(f)) {
            out.flow(flow)?;
            for (d, side) in flow
                .sides
                .iter()
                .enumerate()
                .filter(|(d, _)| self.filter.dir(*d))
            {
                let id = flow.id;
                let dir = DIR[d];
                let mut track =
                    Track::new(idx.records(flow.key(d)), side.start, side.end, self.limit)?;
                let mut file: Option<BufWriter<fs::File>> = None;
                let mut prev = side.start;
                let mut previous_frame = None;
                let mut reported = 0;
                loop {
                    let piece = track.next(&mut data)?;
                    let next = piece.map(|s| s.seq).or(side.end);
                    if let (Some(start), Some(end)) = (prev, next)
                        && end > start
                    {
                        if let Some(mut w) = file.take() {
                            w.flush()?
                        }
                        if reported < self.limit {
                            out.row("gap",json!({"stream":id,"direction":dir,"seq":start,"end":end,"previous_frame":previous_frame,"next_frame":piece.map(|s|s.frame)}),
                              format_args!("  {dir} GAP [{start},{end}) bytes={}",end-start))?;
                            reported += 1;
                        }
                    }
                    let Some(s) = piece else { break };
                    if let Some(dest) = &self.out_dir {
                        if file.is_none() {
                            let path = dest.join(format!("stream-{id}-{dir}-{}.bin", s.seq));
                            file = Some(BufWriter::new(fs::File::create_new(&path).with_context(
                                || format!("creating {} (refusing to overwrite)", path.display()),
                            )?));
                            out.row(
                                "export",
                                json!({"stream":id,"direction":dir,"seq":s.seq,"file":path.to_string_lossy()}),
                                format_args!("  {dir} export {}", path.display()),
                            )?;
                        }
                        file.as_mut().unwrap().write_all(data.get(s)?)?;
                    }
                    if self.segments {
                        out.row("segment",json!({"stream":id,"direction":dir,"seq":s.seq,"end":s.end(),"frame":s.frame,"offset":s.pos,"time_ns":s.ns}),
                            format_args!("  {dir} [{},{}) frame={} offset={}",s.seq,s.end(),s.frame,s.pos))?;
                    }
                    prev = Some(s.end());
                    previous_frame = Some(s.frame);
                }
                if let Some(mut w) = file {
                    w.flush()?
                }
                for c in &track.conflicts {
                    out.row(
                        "overlap_conflict",
                        json!({"stream":id,"direction":dir,"conflict":c}),
                        format_args!(
                            "  {dir} CONFLICT [{},{}) frames={},{}",
                            c.seq, c.end, c.first_frame, c.other_frame
                        ),
                    )?;
                }
                let m = &track.metrics;
                out.row("stream_summary",json!({"stream":id,"direction":dir,"metrics":m,"side":side}),
                    format_args!("  {dir} unique={} repeat={} conflict={} gaps={} gap_bytes={} truncated={} ambiguous_seq={}",m.unique_bytes,m.repeat_bytes,m.conflict_bytes,m.gaps,m.gap_bytes,side.truncated,side.ambiguous_seq))?;
            }
        }
        idx.check_source()
    }
}

fn run() -> Result<()> {
    #[cfg(windows)]
    if std::env::args_os().len() == 1 {
        return menu::run();
    }
    execute(Cli::parse())
}

fn execute(cli: Cli) -> Result<()> {
    let mut out = Output {
        json: cli.json,
        writer: BufWriter::new(io::stdout()),
        pending: None,
        #[cfg(unix)]
        report: None,
    };
    match cli.command {
        #[cfg(unix)]
        Command::Timeline(input) => input.run(None, false, None, &cli.index, &mut out)?,
        #[cfg(unix)]
        Command::Check(cmd) => cmd.run(&cli.index, &mut out)?,
        #[cfg(unix)]
        Command::Preserve(cmd) => cmd.run(&mut out)?,
        #[cfg(unix)]
        Command::Batch(cmd) => cmd.run(&cli.index, &mut out)?,
        #[cfg(unix)]
        Command::Cleanup(cmd) => cmd.run(&cli.index, &mut out)?,
        #[cfg(unix)]
        Command::Locate(cmd) => {
            cmd.input
                .run(Some(&cmd.query), cmd.candidates, None, &cli.index, &mut out)?
        }
        #[cfg(unix)]
        Command::Slice(cmd) => cmd.run(&cli.index, &mut out)?,
        Command::Index { file } => {
            ensure!(!cli.index.no_cache, "index requires persistent storage");
            let idx = Index::open(&file, &cli.index)?;
            ensure!(
                idx.path.is_some(),
                "use --rebuild to replace an older index"
            );
            out.index("input", &idx)?;
        }
        Command::Info { file, filter } => {
            let idx = Index::open(&file, &cli.index)?;
            filter.check(idx.flows().len())?;
            out.index("input", &idx)?;
            for f in idx.flows().iter().filter(|f| {
                filter.flow(f)
                    && filter
                        .direction
                        .is_none_or(|d| f.sides[d as usize].packets > 0)
            }) {
                out.flow(f)?;
            }
        }
        Command::Reassemble(cmd) => cmd.run(&cli.index, &mut out)?,
        Command::Search(cmd) => cmd.run(&cli.index, &mut out, false)?,
        #[cfg(unix)]
        Command::Diagnose(cmd) => cmd.run(&cli.index, &mut out)?,
        Command::Diff(cmd) => cmd.run(&cli.index, &mut out)?,
    }
    out.finish()
}
fn main() -> ExitCode {
    if let Err(e) = run() {
        if e.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
        {
            return ExitCode::SUCCESS;
        }
        eprintln!("pcapx: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
