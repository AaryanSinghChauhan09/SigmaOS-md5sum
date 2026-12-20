use pretty_assertions::assert_eq;
use sigmaos_md5sum::{hex_digest, md5};

#[test]
fn known_vectors() {
    assert_eq!(hex_digest(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex_digest(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        hex_digest(b"The quick brown fox jumps over the lazy dog"),
        "9e107d9d372bb6826bd81d3542a419d6"
    );
}

#[test]
fn digest_len() {
    assert_eq!(md5(b"test").len(), 16);
}

// ---- binary-level differential tests vs GNU md5sum 9.4 ----

use std::path::PathBuf;
use std::os::unix::process::CommandExt;
use std::process::Command;

fn gnu_md5sum() -> Command {
    let mut c = Command::new("/usr/bin/md5sum");
    c.arg0("md5sum");
    c
}

fn sigmaos_md5sum() -> Command {
    // argv[0] must be "md5sum" for byte-identical diagnostics.
    let mut c = Command::new(env!("CARGO_BIN_EXE_md5sum"));
    c.arg0("md5sum");
    c
}

fn run_pair(args: &[&str], dir: &std::path::Path) -> (std::process::Output, std::process::Output) {
    let g = gnu_md5sum()
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let s = sigmaos_md5sum()
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (g, s)
}

fn fixture() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "md5sum-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("f1"), b"hello\n").unwrap();
    std::fs::write(d.join("f2"), b"world\n").unwrap();
    std::fs::write(d.join("empty"), b"").unwrap();
    std::fs::write(d.join("bin"), &[0u8, 1, 2, 255, 254]).unwrap();
    d
}

fn assert_pair(args: &[&str]) {
    let d = fixture();
    let (g, s) = run_pair(args, &d);
    assert_eq!(
        (g.status.code(), String::from_utf8_lossy(&g.stdout), String::from_utf8_lossy(&g.stderr)),
        (s.status.code(), String::from_utf8_lossy(&s.stdout), String::from_utf8_lossy(&s.stderr)),
        "args: {:?}",
        args
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn diff_basic() {
    for args in [
        vec!["f1"],
        vec!["f1", "f2", "empty", "bin"],
        vec!["--tag", "f1"],
        vec!["-b", "f1"],
        vec!["-t", "f1"],
        vec!["-z", "f1"],
        vec!["nonexistent"],
        vec!["--bogus"],
        vec!["-x"],
        vec!["--check=x"],
        vec!["--st"],
        vec!["--ignore-missing", "f1"],
        vec!["-w", "f1"],
        vec!["--status", "f1"],
        vec!["--quiet", "f1"],
        vec!["--strict", "f1"],
        vec!["-z", "-c", "f1"],
        vec!["-b", "-c", "f1"],
        vec!["--tag", "-c", "f1"],
    ] {
        assert_pair(&args);
    }
}

#[test]
fn diff_check_mode() {
    let d = fixture();
    // Generate a checksum file with GNU.
    let sums = Command::new("/usr/bin/md5sum")
        .args(["f1", "f2", "empty"])
        .current_dir(&d)
        .output()
        .unwrap();
    std::fs::write(d.join("sums.txt"), &sums.stdout).unwrap();
    std::fs::write(d.join("tags.txt"), {
        let t = Command::new("/usr/bin/md5sum")
            .args(["--tag", "f1", "f2"])
            .current_dir(&d)
            .output()
            .unwrap();
        t.stdout
    })
    .unwrap();
    // Corrupted + malformed variants.
    let mut bad = sums.stdout.clone();
    bad[0] = b'0';
    std::fs::write(d.join("bad.txt"), &bad).unwrap();
    std::fs::write(d.join("malformed.txt"), b"not a checksum\n").unwrap();
    std::fs::write(
        d.join("missing.txt"),
        b"d41d8cd98f00b204e9800998ecf8427e  nonexistent\n",
    )
    .unwrap();

    for args in [
        vec!["-c", "sums.txt"],
        vec!["-c", "tags.txt"],
        vec!["-c", "bad.txt"],
        vec!["-c", "malformed.txt"],
        vec!["-c", "missing.txt"],
        vec!["-c", "--ignore-missing", "missing.txt"],
        vec!["-c", "--strict", "malformed.txt"],
        vec!["-c", "-w", "malformed.txt"],
        vec!["-c", "--quiet", "bad.txt"],
        vec!["-c", "--status", "bad.txt"],
        vec!["-c", "sums.txt", "bad.txt"],
        vec!["-c", "nonexistent-check.txt"],
    ] {
        let (g, s) = run_pair(&args, &d);
        assert_eq!(
            (g.status.code(), String::from_utf8_lossy(&g.stdout), String::from_utf8_lossy(&g.stderr)),
            (s.status.code(), String::from_utf8_lossy(&s.stdout), String::from_utf8_lossy(&s.stderr)),
            "args: {:?}",
            args
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn diff_help_version() {
    for args in [vec!["--help"], vec!["--version"]] {
        assert_pair(&args);
    }
}
