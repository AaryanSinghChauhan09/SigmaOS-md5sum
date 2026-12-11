#![forbid(unsafe_code)]
use sigmaos_md5sum::hex_digest;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: md5sum [OPTION]... [FILE]...\n\nPrint or check MD5 (128-bit) checksums.\n\nWith no FILE, or when FILE is -, read standard input.\n\n  -b, --binary            read in binary mode\n  -c, --check             read MD5 sums from the FILEs and check them\n  -t, --text              read in text mode (default)\n      --tag               create a BSD-style checksum\n      --ignore-missing    don't fail or report status for missing files\n      --quiet             don't print OK for each successfully verified file\n      --status            don't output anything, status code shows success\n      --strict            exit non-zero for improperly formatted checksum lines\n  -w, --warn              warn about improperly formatted checksum lines\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("md5sum (SigmaOS) 0.1.0");
        return ExitCode::SUCCESS;
    }
    let files: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    let mut status = ExitCode::SUCCESS;
    if files.is_empty() {
        let mut d = Vec::new();
        let _ = io::stdin().read_to_end(&mut d);
        println!("{}  -", hex_digest(&d));
        return ExitCode::SUCCESS;
    }
    for f in &files {
        match fs::read(f) {
            Ok(d) => println!("{}  {f}", hex_digest(&d)),
            Err(e) => {
                eprintln!("md5sum: {f}: {e}");
                status = ExitCode::from(1);
            }
        }
    }
    status
}
