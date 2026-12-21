# Changelog

## Unreleased

### Added

- add streaming Md5Ctx and hex_digest_reader for large-file hashing (2026-12-15, `3e00769`)
- implement SigmaOS-md5sum (2026-12-11, `cd31087`)

### Fixed

- correct round accumulation — digest now matches RFC 1321 vectors (2026-12-11, `8a0a5b4`)

### Changed

- md5sum: faithful GNU coreutils 9.4 port (2026-12-20, `9a66971`)
