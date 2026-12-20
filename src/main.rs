#![forbid(unsafe_code)]
//! md5sum — faithful GNU coreutils 9.4 port entry point.

use sigmaos_md5sum::md5sum_run;
use std::env;
use std::os::unix::ffi::OsStrExt;

fn main() {
    let prog = env::args_os()
        .next()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_else(|| b"md5sum".to_vec());
    let args: Vec<Vec<u8>> = env::args_os()
        .skip(1)
        .map(|s| s.as_bytes().to_vec())
        .collect();
    md5sum_run(&prog, &args);
}
