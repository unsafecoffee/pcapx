//! Distinguish observed boundary evidence from input integrity. Neither the
//! extrema nor the distance between two recorded packets proves packet loss.
use super::{
    Counts, Input, Inventory, Options, Output, Query, ReadOptions, Span, TimeZone, Window, clock,
    interval,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use serde_json::json;
use std::fs;

#[derive(Serialize)]
pub(super) struct Coverage {
    pub status: &'static str,
    pub outside: bool,
    before_ns: Option<u64>,
    after_ns: Option<u64>,
}
impl Coverage {
    pub fn new(window: Option<Window>, observed: Option<Span>) -> Self {
        let Some(w) = window else {
            return Self {
                status: "not_requested",
                outside: false,
                before_ns: None,
                after_ns: None,
            };
        };
        let Some(s) = observed else {
            return Self {
                status: "empty",
                outside: true,
                before_ns: None,
                after_ns: None,
            };
        };
        // Durations are clipped to the request, even for wholly disjoint ranges.
        let before = s.min_ns.clamp(w.from_ns, w.to_ns).abs_diff(w.from_ns);
        let after = w
            .to_ns
            .abs_diff(s.max_ns.saturating_add(1).clamp(w.from_ns, w.to_ns));
        let status = match (s.intersects(w), before != 0, after != 0) {
            (false, _, _) => "disjoint",
            (_, true, true) => "both_edges_outside",
            (_, true, false) => "start_outside",
            (_, false, true) => "end_outside",
            _ => "bracketed",
        };
        Self {
            status,
            outside: before > 0 || after > 0,
            before_ns: Some(before),
            after_ns: Some(after),
        }
    }

    pub fn warn(&self, tz: &TimeZone, observed: Option<Span>) {
        if self.outside {
            eprintln!(
                "window extends outside observed timestamps ({}), coverage={}. Earlier packets may have rotated out or later packets may not yet be available",
                interval(tz, observed),
                self.status
            );
        }
    }
}

impl ReadOptions {
    pub(super) fn validate(
        &self,
        counts: &Counts,
        errors: usize,
        coverage: &Coverage,
        extracting: bool,
    ) -> Result<()> {
        if self.require_coverage {
            ensure!(
                counts.observed.is_some() && !coverage.outside && !counts.partial,
                "--require-coverage failed: coverage={}, input_partial={}",
                coverage.status,
                counts.partial
            );
        }
        let tail_only = self.allow_tail && counts.empty_tails == 0 && counts.missing == 0;
        if !self.allow_partial && (errors != 0 || (extracting && counts.partial && !tail_only)) {
            bail!(
                "incomplete inputs; --allow-tail accepts only unfinished tails after complete frames. Use --allow-partial only if all reported omissions are acceptable"
            );
        }
        Ok(())
    }
}

#[derive(Args)]
pub struct Check {
    #[command(flatten)]
    input: Input,
    #[command(flatten)]
    query: Query,
    /// Also inspect reassembled TCP sequences inside the selected interval
    #[arg(long)]
    tcp: bool,
    /// Maximum gaps between disjoint file spans to print (total always counted)
    #[arg(long, default_value_t = 20)]
    limit: usize,
}

impl Check {
    pub fn run(&self, opts: &Options, out: &mut Output) -> Result<()> {
        let read = &self.input.read;
        let tz = clock::zone(&read.tz)?;
        let window = self.query.optional(&tz)?;
        let root = fs::canonicalize(&self.input.path)
            .with_context(|| format!("opening {}", self.input.path.display()))?;
        let mut inv = Inventory::build(root, read, opts)?;
        let counts = inv.select(window, false, None)?;
        inv.verify(window.is_some())?;
        let coverage = Coverage::new(window, counts.observed);
        coverage.warn(&tz, counts.observed);
        let mut gaps = 0;
        let mut horizon: Option<i64> = None;
        let mut backwards = 0;
        let mut shortened = 0;
        let mut growing = 0;
        let mut empty = 0;
        let mut overlap = 0;
        for row in &inv.rows {
            let t = &row.entry.table;
            backwards += t.backwards;
            shortened += t.shortened;
            growing += usize::from(row.growing());
            empty += usize::from(t.frames == 0);
            if row.show
                || row.growing()
                || t.partial()
                || t.backwards > 0
                || t.shortened > 0
                || t.frames == 0
            {
                row.report(&tz, false, out)?;
            }
            let Some(s) = t.span else { continue };
            if let Some(prev) = horizon {
                if s.min_ns <= prev {
                    overlap += 1;
                } else {
                    let mut from = prev.saturating_add(1);
                    let mut to = s.min_ns;
                    if let Some(w) = window {
                        from = from.max(w.from_ns);
                        to = to.min(w.to_ns);
                    }
                    if from < to {
                        gaps += 1;
                        if gaps <= self.limit {
                            out.row(
                                "span_gap",
                                json!({"from_ns":from,"to_ns":to,"duration_ns":to.abs_diff(from)}),
                                format_args!(
                                    "  no file span [{} .. {})",
                                    clock::display(&tz, from),
                                    clock::display(&tz, to)
                                ),
                            )?;
                        }
                    }
                }
            }
            horizon = Some(horizon.map_or(s.max_ns, |old| old.max(s.max_ns)));
        }
        let fields = json!({
            "window":window,"observed":counts.observed,"selected":counts.selected,"coverage":coverage,
            "outside_observed":coverage.outside,"files":inv.rows.len(),"selected_files":counts.files,
            "matches":counts.packets,"empty_files":empty,"incomplete_tails":counts.tails,
            "missing_timestamps":counts.missing,"backwards":backwards,"shortened":shortened,
            "growing":growing,"partial":counts.partial,"errors":inv.errors,"span_gaps":gaps,
            "overlapping_files":overlap,"derived_skipped":inv.cache.derived,
            "scanned":inv.cache.scanned,"reused":inv.cache.reused,
        });
        out.row("check_summary",fields,format_args!(
            "check files={} observed={} selected={} frames={} coverage={} partial={} errors={} empty={empty} incomplete_tails={} missing_time={} growing={growing} shortened={shortened} backwards={backwards} overlap={overlap} span_gaps={gaps} (file intervals alone cannot prove loss)",
            inv.rows.len(),interval(&tz,counts.observed),interval(&tz,counts.selected),counts.packets,
            coverage.status,counts.partial,inv.errors,counts.tails,counts.missing
        ))?;
        read.validate(&counts, inv.errors, &coverage, false)?;
        if self.tcp {
            let view = super::View::from_inventory(inv, counts, window, window, coverage)?;
            let index = crate::Index::window(view, opts)?;
            let report = super::tcp::integrity(&index)?;
            index.source.report(out)?;
            report.report(out)
        } else {
            inv.cache.save(inv.rows.iter().map(|r| r.entry.as_ref()))
        }
    }
}
