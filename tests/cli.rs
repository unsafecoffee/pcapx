//! Exercise the executable with an independent capture writer and byte-map
//! oracle. Python is only a test dependency; production is a single binary.
#[test]
fn capture_regressions() {
    let status = std::process::Command::new(if cfg!(windows) { "python" } else { "python3" })
        .args(["-m", "unittest", "discover", "-s", "tests", "-v"])
        .env("PCAPX", env!("CARGO_BIN_EXE_pcapx"))
        .status()
        .expect("python3 (3.9 or later) is required to run the capture regressions");
    assert!(
        status.success(),
        "capture regression suite failed: {status}"
    );
}
