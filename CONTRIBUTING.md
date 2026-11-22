# Contributing to `s3nomi_app`

Thank you for your interest in contributing to **`s3nomi_app`**! This document outlines our architectural rules, code hygiene, and quality standards.

---

## 1. Core Architectural Mandates

Before writing code, understand the architectural contract:

1. **"Everything possible in Rust code, Flutter handles UI only."**
   - Zero business, cryptographic, session, or validation logic in Dart.
   - All state, quota calculations, formatting, layout preferences, and crypto live in `rust/src/api/`.
   - Dart views are strictly presentation and input dispatchers.
2. **Zero-Knowledge by Design:**
   - Plaintext data must never be transmitted over the network unencrypted.
   - Payloads must satisfy Shannon entropy $H \ge 7.9$ bits/byte before transmission.
   - Cryptographic keys must be zeroized in memory immediately after use (`zeroize::Zeroize`).
   - Fresh 12-byte CSPRNG nonces must be generated for every encryption operation. Static nonce reuse is forbidden.
3. **Zero Layout Overflows under $2.0\times$ Font Magnification:**
   - Every layout must be responsive and fluid.
   - Hardcoded pixel heights that constrain text are forbidden.
   - Use `Wrap`, `Flexible`, `SingleChildScrollView`, and adaptive flex layouts.
4. **Accessible Touch Targets:**
   - Every interactive element (buttons, tabs, icon buttons, list tiles) must meet or exceed **$48\times 48\text{ dp}$**.

---

## 2. Testing Mandates

All pull requests must maintain our test standards:

### Rust Domain Branch Coverage: 100%
Any new Rust function or branch must have corresponding unit tests in `rust/src/api/`:
```bash
cd rust
cargo +nightly llvm-cov --ignore-filename-regex "frb_generated"
```
**PRs will be rejected if domain coverage drops below 100.00%.**

### Native Desktop Driver Tests
UI changes must be verified using Flutter driver integration tests in `integration_test/`:
```bash
# Verify view coverage
flutter test -d linux integration_test/view_coverage_test.dart

# Verify WCAG AAA accessibility & 2.0x text scaling
flutter test -d linux integration_test/accessibility_driver_test.dart

# Verify theme presets & responsive modes
flutter test -d linux integration_test/theme_and_responsive_driver_test.dart

# Verify error boundaries & security lockouts
flutter test -d linux integration_test/error_handling_driver_test.dart
```

---

## 3. Pull Request Checklist

Before submitting a PR, verify:

- [ ] `cargo test --manifest-path rust/Cargo.toml` passes all unit tests.
- [ ] `cargo +nightly llvm-cov --ignore-filename-regex "frb_generated"` shows 100% line and region coverage.
- [ ] `./tool/generate_frb.sh` (and `./tool/build_web_wasm.sh` when Web FFI changes) was run if Rust API signatures changed.
- [ ] `cargo build --release --manifest-path rust/Cargo.toml` and `flutter build linux --debug` succeeded.
- [ ] `flutter test` passes all headless unit and backend tests.
- [ ] All `integration_test/*.dart` suites pass on desktop.
- [ ] `dart analyze` reports **0 issues**.
- [ ] All new UI controls include descriptive `Semantics` and $\ge 48\text{ dp}$ targets.
- [ ] Commits follow Conventional Commits format (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`).
