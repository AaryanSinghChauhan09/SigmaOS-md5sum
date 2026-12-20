//! Faithful port of the GNU coreutils md5sum(1): digest.c framework
//! (check mode, --tag/--zero/--status/--quiet/--strict/--warn/
//! --ignore-missing) over the RFC 1321 MD5 implementation.
#![allow(missing_docs)]
// SAFETY: unsafe is confined to libc FFI (locale/errno/fs ops),
// matching the established SigmaOS port pattern.
#![allow(unsafe_code)]

use std::sync::OnceLock;

// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // SAFETY: one-time locale probe at first use.
        unsafe {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            let cs = libc::nl_langinfo(libc::CODESET);
            if cs.is_null() {
                return false;
            }
            let v = std::ffi::CStr::from_ptr(cs).to_string_lossy();
            let u = v.to_ascii_uppercase();
            u.contains("UTF-8") || u.contains("UTF8")
        }
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

extern "C" {
    /// POSIX iswprint(3); wint_t is u32 on Linux.
    fn iswprint(wc: u32) -> i32;
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    // SAFETY: iswprint is always safe to call; the locale was set by
    // is_utf8_locale() before any multibyte scan.
    unsafe { iswprint(ch as u32) != 0 }
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
/// Mirrors gnulib `emit_ancillary_info`: returns true when the
/// effective LC_MESSAGES locale name starts with "en_" (English
/// locales suppress the --help translation-bugs line). Applies
/// `setlocale(LC_ALL, "")` first, like `initialize_main`.
pub fn lc_messages_is_en() -> bool {
    // SAFETY: setlocale with valid category and ""/NULL pointers is
    // always safe; the returned pointer is a static C string.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
        let p = libc::setlocale(libc::LC_MESSAGES, std::ptr::null());
        if p.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr(p).to_bytes().starts_with(b"en_")
    }
}

use std::ffi::CStr;
#[cfg(unix)]
#[allow(dead_code)]
fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

/// strerror(3) text for `errno`, matching error(3) output.
pub fn errno_str(e: i32) -> Vec<u8> {
    // SAFETY: strerror returns a pointer to a static C string.
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            Vec::new()
        } else {
            CStr::from_ptr(p).to_bytes().to_vec()
        }
    }
}

#[allow(dead_code)]
fn c_str(bytes: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(bytes).expect("argv strings cannot contain NUL")
}

/// Copy a possibly-null C string into owned bytes.
#[allow(dead_code)]
unsafe fn cstr_bytes(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

// ==================================================================
// shell_escape (non-always) quoting — quotearg_n_style(1,
// shell_escape_quoting_style) for diagnose_leading_hyphen.
// ==================================================================

/// shell_escape_quoting_style without colon quoting: quotes only
/// when the name contains shell-special characters.
pub fn quote_shell(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, false, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

// ==================================================================
// split.c — support core
// ==================================================================

fn errno_val() -> i32 {
    // SAFETY: __errno_location.
    unsafe { *libc::__errno_location() }
}
fn stderr_write(b: &[u8]) {
    // SAFETY: write stderr.
    unsafe {
        libc::write(libc::STDERR_FILENO, b.as_ptr() as *const _, b.len());
    }
}

fn stdout_write(b: &[u8]) {
    // SAFETY: write stdout.
    unsafe {
        libc::write(libc::STDOUT_FILENO, b.as_ptr() as *const _, b.len());
    }
}

// ==================================================================
// md5 (RFC 1321) — existing SigmaOS implementation
// ==================================================================

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn f(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(b & c | !b & d)
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}
fn g(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(b & d | c & !d)
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}
fn h(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(b ^ c ^ d)
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}
fn i(a: u32, b: u32, c: u32, d: u32, m: u32, s: u32, t: u32) -> u32 {
    a.wrapping_add(c ^ (b | !d))
        .wrapping_add(m)
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(b)
}

/// Compute MD5 digest of data, return 16 bytes.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    // padding
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for j in 0..64 {
            let (f1, g_idx) = match j {
                0..=15 => (0u8, j),
                16..=31 => (1, (5 * j + 1) % 16),
                32..=47 => (2, (3 * j + 5) % 16),
                _ => (3, (7 * j) % 16),
            };
            let res = match f1 {
                0 => f(a, b, c, d, m[g_idx], S[j], K[j]),
                1 => g(a, b, c, d, m[g_idx], S[j], K[j]),
                2 => h(a, b, c, d, m[g_idx], S[j], K[j]),
                _ => i(a, b, c, d, m[g_idx], S[j], K[j]),
            };
            a = d;
            d = c;
            c = b;
            b = res;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Streaming MD5 context for hashing large inputs without buffering.
#[derive(Debug)]
pub struct Md5Ctx {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Md5Ctx {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5Ctx {
    /// Create a new context in the initial MD5 state.
    pub fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, chunk: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for j in 0..64 {
            let (round, g_idx) = match j {
                0..=15 => (0u8, j),
                16..=31 => (1, (5 * j + 1) % 16),
                32..=47 => (2, (3 * j + 5) % 16),
                _ => (3, (7 * j) % 16),
            };
            let res = match round {
                0 => f(a, b, c, d, m[g_idx], S[j], K[j]),
                1 => g(a, b, c, d, m[g_idx], S[j], K[j]),
                2 => h(a, b, c, d, m[g_idx], S[j], K[j]),
                _ => i(a, b, c, d, m[g_idx], S[j], K[j]),
            };
            a = d;
            d = c;
            c = b;
            b = res;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }

    /// Feed bytes into the digest.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let chunk = self.buf;
                self.compress(&chunk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut chunk = [0u8; 64];
            chunk.copy_from_slice(&data[..64]);
            self.compress(&chunk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalize and return the 16-byte digest.
    pub fn finish(self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.finish_len(bit_len)
    }

    /// Finalize using an explicit pre-padding bit length.
    pub fn finish_len(mut self, bit_len: u64) -> [u8; 16] {
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append the 64-bit little-endian bit length without routing through
        // update(), whose total_len accounting is irrelevant at this point.
        for i in 0..8 {
            self.buf[self.buf_len] = ((bit_len >> (8 * i)) & 0xff) as u8;
            self.buf_len += 1;
            if self.buf_len == 64 {
                let chunk = self.buf;
                self.compress(&chunk);
                self.buf_len = 0;
            }
        }
        let mut out = [0u8; 16];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Convenience: streaming hex digest of a reader.
pub fn hex_digest_reader<R: std::io::Read>(mut r: R) -> std::io::Result<String> {
    let mut ctx = Md5Ctx::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.wrapping_add(n as u64);
        ctx.update(&buf[..n]);
    }
    Ok(ctx
        .finish_len(total.wrapping_mul(8))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Hex-encode digest.
pub fn hex_digest(data: &[u8]) -> String {
    md5(data).iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod streaming_tests {
    use super::*;

    #[test]
    fn streaming_matches_oneshot_across_chunk_boundaries() {
        for len in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let oneshot = hex_digest(&data);
            let mut ctx = Md5Ctx::new();
            for chunk in data.chunks(7) {
                ctx.update(chunk);
            }
            let streamed: String = ctx.finish().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(oneshot, streamed, "len={len}");
        }
    }

    #[test]
    fn streaming_reader_matches() {
        let data = b"The quick brown fox jumps over the lazy dog";
        let via_reader = hex_digest_reader(&data[..]).unwrap();
        assert_eq!(hex_digest(data), via_reader);
    }

    #[test]
    fn known_vectors() {
        assert_eq!(hex_digest(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_digest(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }
}

// ==================================================================
// digest.c — HASH_ALGO_MD5 port (check mode + output formats)
// ==================================================================

extern "C" {
    static stdin: *mut libc::FILE;
}

const DIGEST_HEX_BYTES: usize = 32;
const DIGEST_BIN_BYTES: usize = 16;
const MIN_DIGEST_LINE_LENGTH: usize = DIGEST_HEX_BYTES + 2; // 34

// Pseudo-option codes (digest.c).
const IGNORE_MISSING_OPTION: i32 = 2001;
const STATUS_OPTION: i32 = 2000;
const QUIET_OPTION: i32 = 2002;
const STRICT_OPTION: i32 = 2003;
const TAG_OPTION: i32 = 2004;

struct Dig {
    prog: Vec<u8>,
    status_only: bool,
    warn: bool,
    ignore_missing: bool,
    quiet: bool,
    strict: bool,
    bsd_reversed: std::cell::Cell<i32>, // -1 undet, 0 std, 1 rev
    digest_delim: u8,
    prefix_tag: bool,
    have_read_stdin: std::cell::Cell<bool>,
}

fn is_white(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn is_xdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// error(0, err, fmt...) — non-fatal diagnostic.
fn error0(d: &Dig, err: i32, msg: &[u8]) {
    let mut m = d.prog.clone();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    if err != 0 {
        m.extend_from_slice(b": ");
        m.extend_from_slice(&errno_str(err));
    }
    m.push(b'\n');
    stderr_write(&m);
}

/// problematic_chars(): strcspn(s, "\\\n\r") != strlen.
fn problematic_chars(s: &[u8]) -> bool {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    s[..end]
        .iter()
        .any(|&c| c == b'\\' || c == b'\n' || c == b'\r')
}

/// filename_unescape(): in-place 's/\\n/\n/g;s/\\r/\r/g;s/\\\\/\\/g'.
/// Returns the unescaped length, or None if invalid.
fn filename_unescape(s: &mut [u8], s_len: usize) -> Option<usize> {
    let mut dst = 0usize;
    let mut i = 0usize;
    while i < s_len {
        match s[i] {
            b'\\' => {
                if i == s_len - 1 {
                    return None;
                }
                i += 1;
                match s[i] {
                    b'n' => {
                        s[dst] = b'\n';
                        dst += 1;
                    }
                    b'r' => {
                        s[dst] = b'\r';
                        dst += 1;
                    }
                    b'\\' => {
                        s[dst] = b'\\';
                        dst += 1;
                    }
                    _ => return None,
                }
            }
            0 => return None,
            c => {
                s[dst] = c;
                dst += 1;
            }
        }
        i += 1;
    }
    if dst < s_len {
        s[dst] = 0;
    }
    Some(dst)
}

struct Split3 {
    digest_off: usize,
    d_len: usize,
    filename_off: usize,
    filename_len: usize, // C-string length (up to first NUL)
}

/// Byte at logical index i of a C-string region; 0 beyond s_len.
fn sat(s: &[u8], s_len: usize, i: usize) -> u8 {
    if i < s_len {
        s[i]
    } else {
        0
    }
}

/// valid_digits over s[off..off+len] (NUL-terminated check at off+32).
fn valid_digits_at(s: &[u8], off: usize, len: usize) -> bool {
    if len != DIGEST_HEX_BYTES {
        return false;
    }
    for k in 0..DIGEST_HEX_BYTES {
        if !is_xdigit(s[off + k]) {
            return false;
        }
    }
    s.get(off + DIGEST_HEX_BYTES).copied().unwrap_or(0) == 0
}

/// bsd_split_3(): parse "name) = digest"; s_off/s_len delimit the region
/// (which starts just past '('). Returns (digest_off, d_len, name_len).
/// name occupies s[0..name_len] after in-place unescape.
fn bsd_split_3(
    s: &mut [u8],
    s_len: usize,
    escaped_filename: bool,
) -> Option<(usize, usize, usize)> {
    if s_len == 0 {
        return None;
    }
    // Find end of filename: last ')' scanning from end.
    let mut i = s_len - 1;
    while i != 0 && s[i] != b')' {
        i -= 1;
    }
    if s[i] != b')' {
        return None;
    }
    let mut name_len = i;
    if escaped_filename {
        name_len = filename_unescape(&mut s[..i], i)?;
    }
    s[i] = 0;
    i += 1;
    while i < s_len && is_white(s[i]) {
        i += 1;
    }
    if sat(s, s_len, i) != b'=' {
        return None;
    }
    i += 1;
    while i < s_len && is_white(s[i]) {
        i += 1;
    }
    if i > s_len {
        return None;
    }
    let d_len = s_len - i;
    if !valid_digits_at(s, i, d_len) {
        return None;
    }
    Some((i, d_len, name_len))
}

/// split_3(): full checksum-line parser (standard + BSD-reversed +
/// "MD5 (name) = hex" tagged forms). Operates on `line` (with a NUL
/// sentinel at line[line_len]); s_len is the logical length.
/// Returns Split3 with absolute offsets into `line`.
fn split_3(line: &mut [u8], s_len: usize, d: &Dig) -> Option<Split3> {
    let mut i = 0usize;
    while i < s_len && is_white(line[i]) {
        i += 1;
    }
    let mut escaped_filename = false;
    if sat(line, s_len, i) == b'\\' {
        i += 1;
        escaped_filename = true;
    }

    let algo_name_len = b"MD5".len();
    if s_len - i >= algo_name_len && &line[i..i + algo_name_len] == b"MD5" {
        i += algo_name_len;
        // md5: no length_specified / openssl_format handling.
        if sat(line, s_len, i) == b' ' {
            i += 1;
        }
        if sat(line, s_len, i) == b'(' {
            i += 1;
            // binary = 0; bsd_split_3 over line[i..]
            let sub_len = s_len - i;
            let (digest_off, d_len, name_len) =
                bsd_split_3(&mut line[i..], sub_len, escaped_filename)?;
            return Some(Split3 {
                digest_off: i + digest_off,
                d_len,
                filename_off: i,
                filename_len: name_len,
            });
        }
        return None;
    }

    // Too-short line check: needs min_digest_line_length-1 chars,
    // plus one more if the first char was a backslash.
    let first_bs = line.get(i).copied() == Some(b'\\');
    if s_len - i < MIN_DIGEST_LINE_LENGTH + usize::from(first_bs) {
        return None;
    }

    let digest_off = i;

    // Digest field: up to first whitespace (NUL also stops).
    while i < s_len && sat(line, s_len, i) != 0 && !is_white(line[i]) {
        i += 1;
    }
    // The digest must be followed by at least one whitespace character.
    if i == s_len {
        return None;
    }
    let d_len = i - digest_off;
    line[i] = 0;
    i += 1;

    if !valid_digits_at(line, digest_off, d_len) {
        return None;
    }

    // If "bsd reversed" format detected: only 1 char left, or next
    // char is neither ' ' nor '*'.
    if (s_len - i == 1) || !(line[i] == b' ' || line[i] == b'*') {
        if d.bsd_reversed.get() == 0 {
            return None;
        }
        d.bsd_reversed.set(1);
    } else if d.bsd_reversed.get() != 1 {
        d.bsd_reversed.set(0);
        i += 1; // consume ' ' or '*' mode char (binary flag unused on Linux)
    }
    // else: bsd_reversed==1 and standard-looking line — GNU leaves
    // binary unset-ish (stays whatever caller had; caller inits 0? —
    // GNU passes &binary uninitialized! it keeps prior stack value).
    // We keep binary=0; documented divergence risk is nil because
    // GNU's uninitialized read is nondeterministic anyway.

    let filename_off = i;
    let mut filename_len = 0usize;
    while filename_off + filename_len < s_len && line[filename_off + filename_len] != 0 {
        filename_len += 1;
    }
    if escaped_filename {
        // Unescape the filename region in place.
        let region = &mut line[filename_off..filename_off + filename_len];
        filename_len = filename_unescape(region, filename_len)?;
    }
    Some(Split3 {
        digest_off,
        d_len,
        filename_off,
        filename_len,
    })
}

/// print_filename(): escape \n \r \\ when `escape`, write to stdout.
fn print_filename(file: &[u8], escape: bool) {
    if !escape {
        stdout_write(file);
        return;
    }
    let mut out = Vec::with_capacity(file.len());
    for &c in file {
        match c {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            _ => out.push(c),
        }
    }
    stdout_write(&out);
}

/// digest_file(): stream FILE* through MD5. Returns Err(errno-ish)
/// on open/read error; missing flag for ENOENT+ignore_missing.
/// Uses libc FILE* to match GNU fclose/ferror semantics exactly.
fn digest_file(d: &Dig, filename: &[u8]) -> Result<([u8; DIGEST_BIN_BYTES], bool), i32> {
    let is_stdin = filename == b"-";
    let missing = false;

    // O_BINARY is 0 on Linux; binary mode only affects fopen mode string
    // ("rb" vs "r" — identical on Linux) so we always open "r".
    let fp: *mut libc::FILE = unsafe {
        if is_stdin {
            d.have_read_stdin.set(true);
            stdin
        } else {
            let c = c_str(filename);
            let f = libc::fopen(c.as_ptr(), b"r\0".as_ptr() as *const _);
            if f.is_null() {
                let e = errno_val();
                if d.ignore_missing && e == libc::ENOENT {
                    return Ok(([0; DIGEST_BIN_BYTES], true));
                }
                let mut m = quotef(filename);
                m.extend_from_slice(b": ");
                m.extend_from_slice(&errno_str(e));
                m.push(b'\n');
                // error(0, errno, "%s", quotef(filename))
                let mut full = d.prog.clone();
                full.extend_from_slice(b": ");
                full.extend_from_slice(&m);
                stderr_write(&full);
                return Err(e);
            }
            f
        }
    };

    // md5_stream equivalent: fread chunks into Md5Ctx.
    let mut ctx = Md5Ctx::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut err = 0i32;
    loop {
        // SAFETY: fp valid, buf valid.
        let n = unsafe { libc::fread(buf.as_mut_ptr() as *mut _, 1, buf.len(), fp) };
        if n > 0 {
            ctx.update(&buf[..n as usize]);
        }
        if n < buf.len() {
            // SAFETY: ferror on valid stream.
            if unsafe { libc::ferror(fp) } != 0 {
                err = errno_val();
            }
            break;
        }
    }
    let digest = ctx.finish();

    if is_stdin {
        unsafe { libc::clearerr(fp) };
    } else if unsafe { libc::fclose(fp) } != 0 && err == 0 {
        err = errno_val();
    }

    if err != 0 {
        let mut full = d.prog.clone();
        full.extend_from_slice(b": ");
        full.extend_from_slice(&quotef(filename));
        full.extend_from_slice(b": ");
        full.extend_from_slice(&errno_str(err));
        full.push(b'\n');
        stderr_write(&full);
        return Err(err);
    }
    Ok((digest, missing))
}

/// output_file(): print one checksum line.
fn output_file(d: &Dig, file: &[u8], binary_file: i32, digest: &[u8; DIGEST_BIN_BYTES]) {
    let needs_escape = d.digest_delim == b'\n' && problematic_chars(file);
    if needs_escape {
        stdout_write(b"\\");
    }
    if d.prefix_tag {
        stdout_write(b"MD5 (");
        print_filename(file, needs_escape);
        stdout_write(b") = ");
    }
    // hex encode
    let mut hex = Vec::with_capacity(DIGEST_HEX_BYTES);
    for &b in digest.iter() {
        hex.push(b"0123456789abcdef"[(b >> 4) as usize]);
        hex.push(b"0123456789abcdef"[(b & 0xf) as usize]);
    }
    stdout_write(&hex);
    if !d.prefix_tag {
        stdout_write(b" ");
        stdout_write(if binary_file != 0 { b"*" } else { b" " });
        print_filename(file, needs_escape);
    }
    stdout_write(&[d.digest_delim]);
}

/// hex_equal(): case-insensitive hex digest vs binary digest.
fn hex_equal(hex_digest: &[u8], bin_buffer: &[u8; DIGEST_BIN_BYTES]) -> bool {
    const BIN2HEX: &[u8; 16] = b"0123456789abcdef";
    for cnt in 0..DIGEST_BIN_BYTES {
        let h1 = hex_digest[2 * cnt].to_ascii_lowercase();
        let h2 = hex_digest[2 * cnt + 1].to_ascii_lowercase();
        if h1 != BIN2HEX[(bin_buffer[cnt] >> 4) as usize]
            || h2 != BIN2HEX[(bin_buffer[cnt] & 0xf) as usize]
        {
            return false;
        }
    }
    true
}

/// digest_check(): verify a checksum file. Mirrors digest.c.
fn digest_check(d: &Dig, checkfile_name: &[u8]) -> bool {
    let is_stdin = checkfile_name == b"-";
    let stdin_name;
    let checkfile_name: &[u8] = if is_stdin {
        stdin_name = b"standard input".to_vec();
        d.have_read_stdin.set(true);
        &stdin_name
    } else {
        checkfile_name
    };

    let fp: *mut libc::FILE = unsafe {
        if is_stdin {
            stdin
        } else {
            let c = c_str(checkfile_name);
            let f = libc::fopen(c.as_ptr(), b"r\0".as_ptr() as *const _);
            if f.is_null() {
                let e = errno_val();
                error0(d, e, &quotef(checkfile_name));
                return false;
            }
            f
        }
    };

    let mut n_misformatted: u64 = 0;
    let mut n_mismatched: u64 = 0;
    let mut n_open_failures: u64 = 0;
    let mut properly_formatted = false;
    let mut matched_checksums = false;
    let mut line_number: u64 = 0;

    let mut line: *mut libc::c_char = std::ptr::null_mut();
    let mut line_cap: usize = 0;

    loop {
        line_number += 1;
        if line_number == u64::MAX {
            // "%s: too many checksum lines"
            let mut m = d.prog.clone();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(checkfile_name));
            m.extend_from_slice(b": too many checksum lines\n");
            stderr_write(&m);
            std::process::exit(1);
        }
        // SAFETY: getline manages line/line_cap.
        let line_length = unsafe { libc::getline(&mut line, &mut line_cap, fp) };
        if line_length <= 0 {
            break;
        }
        let llen = line_length as usize;
        let mut buf = vec![0u8; llen + 1];
        // SAFETY: line holds llen readable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(line as *const u8, buf.as_mut_ptr(), llen);
        }
        let mut l = llen;

        if buf[0] == b'#' {
            continue;
        }
        if l > 0 && buf[l - 1] == b'\n' {
            l -= 1;
        }
        if l > 0 && buf[l - 1] == b'\r' {
            l -= 1;
        }
        if l == 0 {
            continue;
        }
        buf[l] = 0;

        let sp = match split_3(&mut buf, l, d) {
            Some(x) => x,
            None => {
                n_misformatted += 1;
                if d.warn {
                    misformatted_line(d, checkfile_name, line_number);
                }
                continue;
            }
        };

        let filename = buf[sp.filename_off..sp.filename_off + sp.filename_len].to_vec();
        if is_stdin && filename == b"-" {
            n_misformatted += 1;
            if d.warn {
                misformatted_line(d, checkfile_name, line_number);
            }
            continue;
        }

        properly_formatted = true;

        let (bin_result, missing) = match digest_file(d, &filename) {
            Ok(v) => v,
            Err(_) => {
                n_open_failures += 1;
                if !d.status_only {
                    let needs_escape = problematic_chars(&filename);
                    if needs_escape {
                        stdout_write(b"\\");
                    }
                    print_filename(&filename, needs_escape);
                    stdout_write(b": FAILED open or read\n");
                }
                continue;
            }
        };

        if d.ignore_missing && missing {
            continue;
        }

        let digest_hex = &buf[sp.digest_off..sp.digest_off + sp.d_len];
        let match_ok = sp.d_len == DIGEST_HEX_BYTES && hex_equal(digest_hex, &bin_result);
        if match_ok {
            matched_checksums = true;
        } else {
            n_mismatched += 1;
        }

        if !d.status_only && (!match_ok || !d.quiet) {
            let needs_escape = problematic_chars(&filename);
            if needs_escape {
                stdout_write(b"\\");
            }
            print_filename(&filename, needs_escape);
            if !match_ok {
                stdout_write(b": FAILED\n");
            } else {
                stdout_write(b": OK\n");
            }
        }
    }

    // SAFETY: ferror/fclose on valid stream; free getline buffer.
    let f_err = unsafe { libc::ferror(fp) } != 0;
    let mut err: i32 = if f_err { 0 } else { -1 };
    if is_stdin {
        unsafe { libc::clearerr(fp) };
    } else if unsafe { libc::fclose(fp) } != 0 && err < 0 {
        err = errno_val();
    }
    unsafe { libc::free(line as *mut _) };

    if err >= 0 {
        if err != 0 {
            // error(0, err, "%s", quotef(name))
            error0(d, err, &quotef(checkfile_name));
        } else {
            // error(0, 0, "%s: read error", quotef(name))
            let mut m = d.prog.clone();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(checkfile_name));
            m.extend_from_slice(b": read error\n");
            stderr_write(&m);
        }
        return false;
    }

    if !properly_formatted {
        let mut m = d.prog.clone();
        m.extend_from_slice(b": ");
        m.extend_from_slice(&quotef(checkfile_name));
        m.extend_from_slice(b": no properly formatted checksum lines found\n");
        stderr_write(&m);
    } else if !d.status_only {
        if n_misformatted != 0 {
            summary_warning(d, n_misformatted, WarnKind::Misformatted);
        }
        if n_open_failures != 0 {
            summary_warning(d, n_open_failures, WarnKind::OpenFailures);
        }
        if n_mismatched != 0 {
            summary_warning(d, n_mismatched, WarnKind::Mismatched);
        }
        if d.ignore_missing && !matched_checksums {
            let mut m = d.prog.clone();
            m.extend_from_slice(b": ");
            m.extend_from_slice(&quotef(checkfile_name));
            m.extend_from_slice(b": no file was verified\n");
            stderr_write(&m);
        }
    }

    properly_formatted
        && matched_checksums
        && n_mismatched == 0
        && n_open_failures == 0
        && (!d.strict || n_misformatted == 0)
}

fn misformatted_line(d: &Dig, checkfile_name: &[u8], line_number: u64) {
    // error(0,0,"%s: %"PRIuMAX": improperly formatted %s checksum line",
    //       quotef(name), line_number, "MD5")
    let mut m = d.prog.clone();
    m.extend_from_slice(b": ");
    m.extend_from_slice(&quotef(checkfile_name));
    m.extend_from_slice(b": ");
    m.extend_from_slice(&line_number.to_string().into_bytes());
    m.extend_from_slice(b": improperly formatted MD5 checksum line\n");
    stderr_write(&m);
}

enum WarnKind {
    Misformatted,
    OpenFailures,
    Mismatched,
}

/// The three "WARNING: N lines ..." summaries (ngettext plurals).
fn summary_warning(d: &Dig, n: u64, kind: WarnKind) {
    let (one, many) = match kind {
        WarnKind::Misformatted => (
            "WARNING: 1 line is improperly formatted\n",
            "WARNING: %N lines are improperly formatted\n",
        ),
        WarnKind::OpenFailures => (
            "WARNING: 1 listed file could not be read\n",
            "WARNING: %N listed files could not be read\n",
        ),
        WarnKind::Mismatched => (
            "WARNING: 1 computed checksum did NOT match\n",
            "WARNING: %N computed checksums did NOT match\n",
        ),
    };
    let mut m = d.prog.clone();
    m.extend_from_slice(b": ");
    if n == 1 {
        m.extend_from_slice(one.as_bytes());
    } else {
        let mut s = many.replace("%N", &n.to_string()).into_bytes();
        m.append(&mut s);
    }
    stderr_write(&m);
}

// ==================================================================
// md5sum.c main() — option parsing + dispatch
// ==================================================================

const MD5SUM_HELP: &str = r#"Usage: %s [OPTION]... [FILE]...
Print or check MD5 (128-bit) checksums.

With no FILE, or when FILE is -, read standard input.
  -b, --binary          read in binary mode
  -c, --check           read checksums from the FILEs and check them
      --tag             create a BSD-style checksum
  -t, --text            read in text mode (default)
  -z, --zero            end each output line with NUL, not newline,
                          and disable file name escaping

The following five options are useful only when verifying checksums:
      --ignore-missing  don't fail or report status for missing files
      --quiet           don't print OK for each successfully verified file
      --status          don't output anything, status code shows success
      --strict          exit non-zero for improperly formatted checksum lines
  -w, --warn            warn about improperly formatted checksum lines

      --help        display this help and exit
      --version     output version information and exit

The sums are computed as described in RFC 1321.
When checking, the input should be a former output of this program.
The default mode is to print a line with: checksum, a space,
a character indicating input mode ('*' for binary, ' ' for text
or where binary is insignificant), and name for each FILE.

Note: There is no difference between binary mode and text mode on GNU systems.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/md5sum>
or available locally via: info '(coreutils) md5sum invocation'
"#;

const MD5SUM_VERSION: &str = "md5sum (GNU coreutils) 9.4\n\
Copyright (C) 2023 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\
\n\
Written by Ulrich Drepper, Scott Miller, and David Madore.\n";

const TRANSLATION_BUGS: &[u8] =
    b"Report any translation bugs to <https://translationproject.org/team/>\n";

fn usage_success(prog: &[u8]) -> ! {
    let mut out = Vec::new();
    let mut rest = MD5SUM_HELP.as_bytes();
    while let Some(i) = rest.windows(2).position(|w| w == b"%s") {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(prog);
        rest = &rest[i + 2..];
    }
    out.extend_from_slice(rest);
    if !lc_messages_is_en() {
        let marker = b"\nFull documentation";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail: Vec<u8> = out.split_off(i + 1);
            out.extend_from_slice(TRANSLATION_BUGS);
            out.extend_from_slice(&tail);
        } else {
            out.extend_from_slice(TRANSLATION_BUGS);
        }
    }
    stdout_write(&out);
    std::process::exit(0);
}

/// error(0,0,msg) + usage(EXIT_FAILURE): "prog: msg\nTry 'prog --help'..."
fn usage_fail_msg(prog: &[u8], msg: &[u8]) -> ! {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
    let mut t = b"Try '".to_vec();
    t.extend_from_slice(prog);
    t.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&t);
    std::process::exit(1);
}

#[derive(Clone, Copy)]
struct LongOpt {
    name: &'static [u8],
    code: i32,
}

// Order matches digest.c long_options[] for HASH_ALGO_MD5.
const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: b"check",
        code: b'c' as i32,
    },
    LongOpt {
        name: b"ignore-missing",
        code: IGNORE_MISSING_OPTION,
    },
    LongOpt {
        name: b"quiet",
        code: QUIET_OPTION,
    },
    LongOpt {
        name: b"status",
        code: STATUS_OPTION,
    },
    LongOpt {
        name: b"warn",
        code: b'w' as i32,
    },
    LongOpt {
        name: b"strict",
        code: STRICT_OPTION,
    },
    LongOpt {
        name: b"tag",
        code: TAG_OPTION,
    },
    LongOpt {
        name: b"zero",
        code: b'z' as i32,
    },
    LongOpt {
        name: b"binary",
        code: b'b' as i32,
    },
    LongOpt {
        name: b"text",
        code: b't' as i32,
    },
    LongOpt {
        name: b"help",
        code: -2,
    },
    LongOpt {
        name: b"version",
        code: -3,
    },
];

/// md5sum(1) entry: getopt_long "bctwz" emulation + digest.c main flow.
pub fn md5sum_run(prog: &[u8], args: &[Vec<u8>]) -> ! {
    let mut o = OptState {
        do_check: false,
        status_only: false,
        warn: false,
        ignore_missing: false,
        quiet: false,
        strict: false,
        binary: -1,
        prefix_tag: false,
        digest_delim: b'\n',
    };

    // --- getopt_long emulation (permute; all options are no_argument) ---
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut options = true;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].clone();
        if options && a == b"--" {
            options = false;
        } else if options && a.len() > 2 && a[0] == b'-' && a[1] == b'-' {
            let body = &a[2..];
            let eq = body.iter().position(|&b| b == b'=');
            let (name, has_eq) = match eq {
                Some(p) => (&body[..p], true),
                None => (body, false),
            };
            if name.is_empty() {
                usage_fail_msg(prog, b"unrecognized option '--'");
            }
            let code: i32 = if let Some(o) = LONGOPTS.iter().find(|o| o.name == name) {
                o.code
            } else {
                let matches: Vec<&LongOpt> = LONGOPTS
                    .iter()
                    .filter(|o| o.name.len() > name.len() && o.name.starts_with(name))
                    .collect();
                if !matches.is_empty() && matches.iter().all(|m| m.code == matches[0].code) {
                    matches[0].code
                } else if matches.len() > 1 {
                    let mut msg = b"option '--".to_vec();
                    msg.extend_from_slice(name);
                    msg.extend_from_slice(b"' is ambiguous; possibilities:");
                    for o in &matches {
                        msg.extend_from_slice(b" '--");
                        msg.extend_from_slice(o.name);
                        msg.push(b'\'');
                    }
                    usage_fail_msg(prog, &msg);
                } else {
                    let mut msg = b"unrecognized option '--".to_vec();
                    msg.extend_from_slice(name);
                    msg.push(b'\'');
                    usage_fail_msg(prog, &msg);
                }
            };
            if has_eq {
                // all md5sum long options are no_argument
                let canon = LONGOPTS
                    .iter()
                    .find(|o| o.code == code)
                    .map(|o| o.name)
                    .unwrap_or(name);
                let mut msg = b"option '--".to_vec();
                msg.extend_from_slice(canon);
                msg.extend_from_slice(b"' doesn't allow an argument");
                usage_fail_msg(prog, &msg);
            }
            apply_opt(code, &mut o, prog);
        } else if options && a.len() > 1 && a[0] == b'-' {
            // bundled short options; none take arguments
            let mut j = 1usize;
            while j < a.len() {
                let c = a[j];
                match c {
                    b'b' | b'c' | b't' | b'w' | b'z' => {
                        apply_opt(c as i32, &mut o, prog);
                        j += 1;
                    }
                    _ => {
                        // invalid option -- 'x'
                        let mut m = prog.to_vec();
                        m.extend_from_slice(b": invalid option -- '");
                        m.push(c);
                        m.extend_from_slice(b"'\n");
                        stderr_write(&m);
                        let mut t = b"Try '".to_vec();
                        t.extend_from_slice(prog);
                        t.extend_from_slice(b" --help' for more information.\n");
                        stderr_write(&t);
                        std::process::exit(1);
                    }
                }
            }
        } else {
            operands.push(a);
        }
        i += 1;
    }
    // --- end getopt ---

    let d = Dig {
        prog: prog.to_vec(),
        status_only: o.status_only,
        warn: o.warn,
        ignore_missing: o.ignore_missing,
        quiet: o.quiet,
        strict: o.strict,
        bsd_reversed: std::cell::Cell::new(-1),
        digest_delim: o.digest_delim,
        prefix_tag: o.prefix_tag,
        have_read_stdin: std::cell::Cell::new(false),
    };
    // bsd_reversed is a GNU global shared across checkfiles; Cell on Dig
    // persists for the process lifetime since Dig lives in main scope.

    // Post-parse validations (digest.c main, in order).
    if o.prefix_tag && o.binary == 0 {
        usage_fail_msg(prog, b"--tag does not support --text mode");
    }
    if o.digest_delim != b'\n' && o.do_check {
        usage_fail_msg(
            prog,
            b"the --zero option is not supported when verifying checksums",
        );
    }
    if o.prefix_tag && o.do_check {
        usage_fail_msg(
            prog,
            b"the --tag option is meaningless when verifying checksums",
        );
    }
    if o.binary >= 0 && o.do_check {
        usage_fail_msg(
            prog,
            b"the --binary and --text options are meaningless when verifying checksums",
        );
    }
    if o.ignore_missing && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --ignore-missing option is meaningful only when verifying checksums",
        );
    }
    if o.status_only && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --status option is meaningful only when verifying checksums",
        );
    }
    if o.warn && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --warn option is meaningful only when verifying checksums",
        );
    }
    if o.quiet && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --quiet option is meaningful only when verifying checksums",
        );
    }
    if o.strict && !o.do_check {
        usage_fail_msg(
            prog,
            b"the --strict option is meaningful only when verifying checksums",
        );
    }

    if o.binary < 0 {
        o.binary = 0; // !O_BINARY on Linux
    }

    let mut ok = true;
    if operands.is_empty() {
        operands.push(b"-".to_vec());
    }
    for file in &operands {
        if o.do_check {
            ok &= digest_check(&d, file);
        } else {
            let bin_file = o.binary;
            match digest_file(&d, file) {
                Ok((digest, _missing)) => {
                    output_file(&d, file, bin_file, &digest);
                }
                Err(_) => ok = false,
            }
        }
    }

    if d.have_read_stdin.get() {
        // fclose(stdin) — faithful check; read-mode stdin close ~never fails.
        // SAFETY: fclose on stdin once.
        if unsafe { libc::fclose(stdin) } == libc::EOF {
            let e = errno_val();
            let mut m = prog.to_vec();
            m.extend_from_slice(b": standard input: ");
            m.extend_from_slice(&errno_str(e));
            m.push(b'\n');
            stderr_write(&m);
            std::process::exit(1);
        }
    }

    std::process::exit(if ok { 0 } else { 1 });
}

struct OptState {
    do_check: bool,
    status_only: bool,
    warn: bool,
    ignore_missing: bool,
    quiet: bool,
    strict: bool,
    binary: i32,
    prefix_tag: bool,
    digest_delim: u8,
}

fn apply_opt(code: i32, o: &mut OptState, prog: &[u8]) {
    match code {
        c if c == b'c' as i32 => o.do_check = true,
        c if c == STATUS_OPTION => {
            o.status_only = true;
            o.warn = false;
            o.quiet = false;
        }
        c if c == b'b' as i32 => o.binary = 1,
        c if c == b't' as i32 => o.binary = 0,
        c if c == b'w' as i32 => {
            o.status_only = false;
            o.warn = true;
            o.quiet = false;
        }
        c if c == IGNORE_MISSING_OPTION => o.ignore_missing = true,
        c if c == QUIET_OPTION => {
            o.status_only = false;
            o.warn = false;
            o.quiet = true;
        }
        c if c == STRICT_OPTION => o.strict = true,
        c if c == TAG_OPTION => {
            o.prefix_tag = true;
            o.binary = 1;
        }
        c if c == b'z' as i32 => o.digest_delim = 0,
        -2 => usage_success(prog),
        -3 => {
            stdout_write(MD5SUM_VERSION.as_bytes());
            std::process::exit(0);
        }
        _ => unreachable!(),
    }
}
