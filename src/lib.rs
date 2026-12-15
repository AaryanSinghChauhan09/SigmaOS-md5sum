//! md5sum — compute MD5 message digest (RFC 1321).
#![forbid(unsafe_code)]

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
