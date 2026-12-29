//! Match a union of log windows in one directory snapshot. A packet is
//! exported once, but contributes to every original log event that contains it.
use super::{
    Export, Input, Inventory, Options, Output, Span, TimeZone, Window, clock, preserve,
    quality::Coverage,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use serde_json::json;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    path::PathBuf,
};

#[derive(Args)]
pub struct Batch {
    #[command(flatten)]
    input: Input,
    /// Text log. One timestamp per line, optionally embedded in a message.
    #[arg(long)]
    log: PathBuf,
    /// Only consider lines containing this literal text
    #[arg(long)]
    contains: Option<String>,
    #[arg(long,default_value="30s",value_parser=clock::duration)]
    before: i64,
    #[arg(long,default_value="30s",value_parser=clock::duration)]
    after: i64,
    /// Report and skip selected lines without a valid timestamp
    #[arg(long)]
    skip_unparsed: bool,
    /// Export faults.pcapng and manifest.json in a new directory
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Serialize)]
struct Event {
    line: usize,
    time_ns: i64,
    window: Window,
    group: usize,
    matches: u64,
}

#[derive(Serialize)]
struct Group {
    window: Window,
    events: usize,
    matches: u64,
    selected: Option<Span>,
    files: usize,
    #[serde(skip)]
    last_file: Option<usize>,
}

fn timestamp(tz: &TimeZone, line: &str) -> Result<i64> {
    // Never guess that a request ID in free text is a Unix timestamp.
    let bytes = line.as_bytes();
    let at = bytes.windows(19).position(|x| {
        x[0..4].iter().all(u8::is_ascii_digit)
            && x[4] == b'-'
            && x[7] == b'-'
            && matches!(x[10], b'T' | b't' | b' ')
            && x[13] == b':'
            && x[16] == b':'
    });
    let Some(start) = at else {
        ensure!(!line.contains(char::is_whitespace), "no timestamp");
        return clock::parse(tz, line);
    };
    let mut end = start + 19;
    if matches!(bytes.get(end), Some(b'.' | b','))
        && bytes.get(end + 1).is_some_and(u8::is_ascii_digit)
    {
        end += 1;
        while bytes.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
    }
    let mut stamp = line
        .get(start..end)
        .context("invalid timestamp")?
        .replace(',', ".");
    let suffix = line[end..].trim_start();
    match suffix.as_bytes().first() {
        Some(b'Z' | b'z')
            if !suffix
                .as_bytes()
                .get(1)
                .is_some_and(u8::is_ascii_alphabetic) =>
        {
            stamp.push('Z')
        }
        Some(b'+' | b'-') if suffix.as_bytes().get(1).is_some_and(u8::is_ascii_digit) => {
            let n = if suffix.as_bytes().get(3) == Some(&b':') {
                6
            } else {
                5
            };
            ensure!(
                !suffix.as_bytes().get(n).is_some_and(u8::is_ascii_digit),
                "invalid offset"
            );
            stamp.push_str(suffix.get(..n).context("incomplete offset")?);
        }
        _ => {}
    }
    clock::parse(tz, &stamp)
}

impl Batch {
    fn events(&self, tz: &TimeZone) -> Result<(Vec<Event>, Vec<usize>)> {
        let file =
            File::open(&self.log).with_context(|| format!("opening {}", self.log.display()))?;
        ensure!(file.metadata()?.is_file(), "log must be a regular file");
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let (mut events, mut skipped) = (vec![], vec![]);
        for number in 1usize.. {
            line.clear();
            let n = reader.by_ref().take(1_048_577).read_line(&mut line)?;
            if n == 0 {
                break;
            }
            ensure!(n <= 1_048_576, "line {number} exceeds 1 MiB");
            let text = line.trim_start_matches('\u{feff}').trim();
            if text.is_empty()
                || text.starts_with('#')
                || self.contains.as_ref().is_some_and(|v| !text.contains(v))
            {
                continue;
            }
            let time_ns = match timestamp(tz, text) {
                Ok(t) => t,
                Err(_) if self.skip_unparsed => {
                    skipped.push(number);
                    continue;
                }
                Err(_) => bail!(
                    "invalid timestamp on log line {number}, use --contains or --skip-unparsed"
                ),
            };
            let window = Window::around(time_ns, self.before, self.after)
                .with_context(|| format!("log line {number}"))?;
            events.push(Event {
                line: number,
                time_ns,
                window,
                group: 0,
                matches: 0,
            });
        }
        ensure!(!events.is_empty(), "no valid log events selected");
        events.sort_unstable_by_key(|e| (e.time_ns, e.line));
        Ok((events, skipped))
    }

    pub fn run(&self, opts: &Options, out: &mut Output) -> Result<()> {
        let read = &self.input.read;
        let tz = clock::zone(&read.tz)?;
        let (mut events, skipped) = self.events(&tz)?;
        let mut groups: Vec<Group> = vec![];
        for e in &mut events {
            if groups
                .last()
                .is_none_or(|g| g.window.to_ns < e.window.from_ns)
            {
                groups.push(Group {
                    window: e.window,
                    events: 0,
                    matches: 0,
                    selected: None,
                    files: 0,
                    last_file: None,
                });
            }
            e.group = groups.len() - 1;
            let g = &mut groups[e.group];
            g.window.to_ns = g.window.to_ns.max(e.window.to_ns);
            g.events += 1;
        }
        let root = fs::canonicalize(&self.input.path)?;
        let mut inv = Inventory::build(root.clone(), read, opts)?;
        let counts = inv.select(None, true, None)?;
        let whole = Window::between(
            events[0].window.from_ns,
            events.last().unwrap().window.to_ns,
        )?;
        let coverage = Coverage::new(Some(whole), counts.observed);
        coverage.warn(&tz, counts.observed);
        read.validate(&counts, inv.errors, &coverage, self.output.is_some())?;
        let dest = self
            .output
            .as_ref()
            .map(|d| preserve::new_output(&root, d))
            .transpose()?;
        let target = dest.as_ref().map(|d| d.join("faults.pcapng"));
        let mut export = target.as_deref().map(Export::new).transpose()?;
        let (mut matches, mut files, mut skipped_bytes) = (0u64, 0usize, 0u64);
        // All events use the same lead and tail, so both edges are monotonic.
        // Difference counts avoid iterating the overlapping log lines per packet.
        let mut delta = vec![0i64; events.len() + 1];
        let candidate = |span: Span| {
            let k = events.partition_point(|e| e.window.to_ns <= span.min_ns);
            events
                .get(k)
                .is_some_and(|e| e.window.from_ns <= span.max_ns)
        };
        for (i, row) in inv.rows.iter_mut().enumerate() {
            row.show = row.entry.table.span.is_some_and(candidate);
            if !row.show {
                continue;
            }
            if let Some(x) = &mut export {
                x.next_source()
            }
            let file = row.entry.source(&row.path)?;
            let prior = matches;
            skipped_bytes += row.entry.table.visit_blocks(
                &file,
                export.is_some().then_some(&row.proof),
                candidate,
                |f, ns, _| {
                    let lo = events.partition_point(|e| e.window.to_ns <= ns);
                    let hi = events.partition_point(|e| e.window.from_ns <= ns);
                    if lo >= hi {
                        return Ok(true);
                    }
                    delta[lo] += 1;
                    delta[hi] -= 1;
                    let group = &mut groups[events[lo].group];
                    group.matches += 1;
                    if group.last_file != Some(i) {
                        group.files += 1;
                        group.last_file = Some(i);
                    }
                    Span::add(&mut group.selected, ns);
                    if let Some(x) = &mut export {
                        x.packet(f, ns)?;
                    }
                    matches += 1;
                    Ok(true)
                },
            )?;
            files += usize::from(matches != prior);
        }
        let mut running = 0;
        for (i, e) in events.iter_mut().enumerate() {
            running += delta[i];
            e.matches = u64::try_from(running)?;
        }
        let tmp = export.map(Export::finish).transpose()?;
        inv.verify(true)?;
        inv.cache.save(inv.rows.iter().map(|r| r.entry.as_ref()))?;
        let mut output = None;
        if let (Some(tmp), Some(path)) = (tmp, target)
            && matches > 0
        {
            tmp.persist_noclobber(&path)?;
            output = Some(path.to_string_lossy().into_owned());
        }
        let missed = events.iter().filter(|e| e.matches == 0).count();
        let fields = json!({
            "events":events.len(),"windows":groups.len(),"unmatched_events":missed,"matches":matches,
            "skipped_lines":skipped,"selected_files":files,"output":output,"observed":counts.observed,
            "skipped_block_bytes":skipped_bytes,"partial":counts.partial,"coverage":coverage,
            "growing":inv.rows.iter().filter(|r|r.growing()).count(),"errors":inv.errors,
            "scanned":inv.cache.scanned,"reused":inv.cache.reused,"derived_skipped":inv.cache.derived,
        });
        if let Some(dir) = &dest {
            preserve::save_json(
                dir,
                "manifest.json",
                &json!({"events":events,"windows":groups,"summary":fields}),
            )?;
        }
        for e in &events {
            let mut event = json!(e);
            event["coverage"] = json!(Coverage::new(Some(e.window), counts.observed));
            out.row(
                "batch_event",
                event,
                format_args!(
                    "line={} at={} window={} matches={}",
                    e.line,
                    clock::display(&tz, e.time_ns),
                    e.group,
                    e.matches
                ),
            )?;
        }
        for (i, g) in groups.iter().enumerate() {
            let mut group = json!(g);
            group["group"] = json!(i);
            out.row(
                "batch_window",
                group,
                format_args!(
                    "window={i} [{} .. {}) events={} matches={} files={}",
                    clock::display(&tz, g.window.from_ns),
                    clock::display(&tz, g.window.to_ns),
                    g.events,
                    g.matches,
                    g.files
                ),
            )?;
        }
        out.row("batch_summary",fields,format_args!("batch events={} windows={} frames={matches} files={files} unmatched={missed} skipped_lines={} partial={} output={}",
            events.len(),groups.len(),skipped.len(),counts.partial,output.as_deref().unwrap_or("-")))
    }
}
