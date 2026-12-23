# AGENTS.md — SigmaOS-md5sum

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Single `main` branch; feature branches only for work needing tests.
- Tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.

## Component notes

- md5sum(1)-compatible MD5 checksum tool
- Faithful port of GNU coreutils 9.4 digest.c (HASH_ALGO_MD5) + RFC 1321:
  getopt_long "bctwz" emulation (permute, unique-prefix long options,
  bundled shorts), -b/-t binary/text (no-op on Linux), -c check mode,
  --tag BSD-style output, -z NUL delimiter + filename-escape disable,
  --ignore-missing/--quiet/--status/--strict/--warn check-mode options.
- Check engine: getline loop, '#' comments, \n/\r unescape,
  "MD5 (name) = hex" tagged + standard + BSD-reversed formats,
  bsd_reversed state machine, hex_equal case-insensitive compare,
  ngettext plural WARNING summaries, exit-status formula.
- digest_file streams via libc FILE* (fread/ferror/fclose) matching
  GNU md5_stream + fclose error semantics; stdin tracked via
  have_read_stdin Cell for the final fclose(stdin) check.
- Differential contract: stdout/stderr/exit byte-identical to GNU
  md5sum 9.4 incl. check-mode edge cases.

## Repository Skill

- Read `.agents/skills/sigmaos-md5sum-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
