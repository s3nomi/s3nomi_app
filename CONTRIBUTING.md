# Contributing to `s3nomi_app`

Thank you for contributing to **`s3nomi_app`**! Before opening a pull request, review [`AGENT.md`](AGENT.md) for the complete module map and change playbooks, and ensure your changes uphold the architectural, security, localization, and verification rules below.

---

## 1. Core Architectural & Code Hygiene Mandates

1. **Thin FRB Facade & Pure-Rust Domain Core:**
   - Keep `rust/src/api/*` as thin `#[flutter_rust_bridge::frb]` wrappers and place domain logic in `rust/src/{claim_pairing,crypto_v3,fs_security,guardian_recovery,local_daemon,local_profile,oob_read,s3_client,session_core,transfer_engine,updater}/` and `rust/src/utc_time.rs` (plus `rust/s3nomi_inspection/`, `rust/s3nomi_cli/`, `rust/s3nomi_loader_verify/`, `rust/s3nomi_frb_stub/`, and `rust/s3nomi_oob_wasm/`).
   - **Never** hand-edit generated files (`rust/src/frb_generated.rs`, `lib/src/rust/**`, or `lib/src/l10n/app_localizations*.dart`). Regenerate them via `./tool/dev.sh codegen` (and `./tool/dev.sh wasm` whenever `rust/src/api/*` changes).
2. **Decoupled UI Package Imports (Enforced by CI):**
   - Hand-written Dart files in `lib/`, `test/`, `integration_test/`, and `test_driver/` must import `package:material_ui/material_ui.dart` and `package:cupertino_ui/cupertino_ui.dart` (plus `package:fluent_ui/fluent_ui.dart` where needed) — **never** `package:flutter/material.dart` or `package:flutter/cupertino.dart` (enforced by [`test/repo_hygiene_test.dart`](test/repo_hygiene_test.dart)).
3. **Compile-Time Cross-Language Contracts:**
   - **Errors:** Return structured `Result<T, S3nomiError>` (`rust/src/errors.rs`) and format user-facing errors through [`lib/src/utils/s3nomi_error_formatter.dart`](lib/src/utils/s3nomi_error_formatter.dart) — never branch on English error substrings.
   - **Widget Keys:** Declare all widget and semantic keys in [`lib/src/constants/widget_keys.dart`](lib/src/constants/widget_keys.dart) (`AppKeys`); raw `Key('...')` / `ValueKey('...')` literals in `lib/` fail [`test/widget_keys_hygiene_test.dart`](test/widget_keys_hygiene_test.dart).
   - **Localization (6 locales):** Add every user-facing string (`771` keys) across all 6 ARB bundles: [`lib/src/l10n/app_en.arb`](lib/src/l10n/app_en.arb) (with `@key.description` metadata) plus `lib/src/l10n/app_{es,ar,zh,ru,hi}.arb` (enforced by [`test/localization_hygiene_test.dart`](test/localization_hygiene_test.dart)).
4. **Zero-Knowledge v3 Security, Transport & Filesystem Guards:**
   - Preserve v3 `S3N\x03` `8 MiB` STREAM ChaCha20-Poly1305 framing (`32B` header with `16B` CSPRNG salt + `8B` CSPRNG base nonce, `12B` derived per-chunk nonces, and `37B` per-chunk Poly1305 AAD), `64 MiB` (`65,536 KiB, t = 3, p = 1`) per-tenant Argon2id key derivation, verbatim non-empty passphrases, default `"pm": "siv"` deterministic prefix-preserving path encryption across `s3nomi_app` and `s3nomi-cli` (opt-in `"pm": "cleartext"` / `--path-mode cleartext`), `.s3nomi-vault-canary.v3` / `.s3nomi-vault-epoch.v3` checks, `x-amz-meta-s3n-bind` Verify-on-Commit, zero OS Keychain escrow (`ColdKit`, `0600` `.s3nomi-profile.v3` with `COMPILED_SECURITY_EPOCH`, `EphemeralAmnesic`), `S3G\x01` `2-of-3` Family Guardian Recovery, and `zeroize::Zeroize` / `ZeroizeOnDrop` (`MlockedSecret32`) memory scrubbing.
   - Enforce `https://` for all non-loopback endpoints, strict WebPKI + TLS 1.3 `X25519MLKEM768` (`0x11ec`) pinning on `s3nomi.net` and `*.s3nomi.net`, SSRF/IMDS/redirect blocking (`Policy::none()`), and `rust/src/fs_security.rs` `O_NOFOLLOW` + `(dev, ino)` + sibling `.s3nomi.part` (`AtomicPartFile`) guards.
5. **Behavior-Named Tests Only:** Name every Rust `#[test]` function, Dart `group()`/`test()` description, Node `.mjs` test, and test file strictly for the behavior or invariant verified—never embed `TODO.md` numbers, ticket IDs, or audit-pass labels.
6. **Tri-Shell Parity & WCAG 2.1 AAA Accessibility:**
   - Maintain parity across `MaterialShell`, `CupertinoShell`, and `FluentShell` (`lib/src/shells/*` and `lib/src/widgets/adaptive/*`).
   - Every interactive control must meet or exceed **$48 \times 48\text{ dp}$**, expose descriptive `Semantics` + `AppAccessibility.announce` vocalizations, maintain WCAG AA/AAA contrast ($\ge 7.0:1$ on semantic status/text tokens via `AdaptiveShellStyle` and `ThemeColors`), and render with **zero `RenderFlex` overflows** at $2.0\times$ text magnification down to `375 dp` width.

---

## 2. Fast Inner Loops & Verification (`./tool/dev.sh`)

Use [`./tool/dev.sh`](tool/dev.sh) for fast cone-scoped checks during development and full pre-PR verification:

```bash
# 1. Rust workspace + OOB WASM sidecar unit tests + clippy -D warnings
./tool/dev.sh rust

# Optional: Rust line/branch coverage audit (nightly llvm-cov)
(cd rust && cargo +nightly llvm-cov --workspace --ignore-filename-regex "frb_generated")

# 2. Fast targeted Flutter/FFI cone check (<15s)
./tool/dev.sh quick test/repo_hygiene_test.dart

# 3. Regenerate FRB & l10n bindings (plus 256 MiB Web WASM if rust/src/api/* changed)
./tool/dev.sh codegen
./tool/dev.sh wasm

# 4. Format changed hand-written Rust & Dart files safely
./tool/dev.sh fmt --check

# 5. Full pre-PR CI gate (use --skip-wasm only when rust/src/api/* and web/ are untouched)
./tool/dev.sh ci

# 6. Adversarial verification gates: headless browser COI E2E, wire differential & Linux runner smoke
./tool/dev.sh web-e2e
./tool/dev.sh linux-smoke
flutter test --no-pub test/s3_wire_differential_mock_test.dart
```

> **Note:** Rust workspace tests run `proptest` suites covering `crypto_v3` (`S3N\x03` / `path_siv`), `guardian_recovery` ($\text{GF}(2^8)$ `0x11B` field axioms and $\binom{N}{T}$ Lagrange recovery), `s3_client`, and `fs_security` TOCTOU/fault invariants. `test/support/s3_wire_contract_suite.dart` verifies dual-target parity between `S3MockEngine` and live `s3nomi --devnet` (`flutter test --preset live-daemon`).

### Desktop & Browser Integration Driver Suites (`integration_test/`)

UI, shell, accessibility, and transfer changes can be exercised in a live native desktop window or Chrome (`./tool/drive_chrome.sh`):

```bash
# Hermetic MockS3Server driver suites (no ../s3nomi daemon required)
flutter test -d linux integration_test/simple_test.dart
flutter test -d linux integration_test/platform_shells_driver_test.dart
flutter test -d linux integration_test/accessibility_driver_test.dart
flutter test -d linux integration_test/theme_and_responsive_driver_test.dart
flutter test -d linux integration_test/error_handling_driver_test.dart
flutter test -d linux integration_test/folder_upload_timeout_driver_test.dart
flutter test -d linux integration_test/live_driver_walkthrough_test.dart

# Live s3nomi --devnet driver & backend suites (requires ../s3nomi release binaries + anvil)
flutter test -d linux integration_test/view_coverage_test.dart
flutter test --preset live-daemon
```

---

## 3. Pull Request Checklist

Before submitting a PR, verify:

- [ ] `./tool/dev.sh ci` (or `./tool/dev.sh ci --skip-wasm` when `rust/src/api/*` and `web/` are unchanged) passes with **0 warnings and 0 test failures**.
- [ ] `./tool/dev.sh fmt --check` passes and `git status` shows no stale or untracked generated files under `rust/src/frb_generated.rs`, `lib/src/rust/`, `lib/src/l10n/`, `web/pkg/`, or `web/pkg-oob/`.
- [ ] Pure-Dart hygiene guards (`test/repo_hygiene_test.dart`, `test/widget_keys_hygiene_test.dart`, `test/localization_hygiene_test.dart`) pass, including zero broken documentation paths.
- [ ] Affected `integration_test/*.dart` driver suites pass on desktop/Chrome.
- [ ] All new UI controls work across Material 3, Cupertino, and Fluent UI with 6-locale (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`) translations, `AppKeys` constants, `Semantics`, $\ge 48 \times 48\text{ dp}$ targets, and $2.0\times$ text scaling.
- [ ] Commits follow Conventional Commits format (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`).
