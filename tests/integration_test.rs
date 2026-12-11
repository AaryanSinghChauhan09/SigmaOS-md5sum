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
