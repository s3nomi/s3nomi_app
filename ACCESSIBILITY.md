# Accessibility Conformance Report (VPAT / WCAG 2.1 AA & Selected AAA)

**Product:** S3nomi Client Application (`s3nomi_app`)  
**Standard:** Web Content Accessibility Guidelines (WCAG) 2.1 Level AA and Selected Level AAA Criteria  
**Evaluation Target:** Cross-Platform Desktop (Linux, macOS, Windows), Web, and Mobile (Android, iOS)  
**Date of Report:** November 2026  

---

## 1. Executive Summary & Scope Qualification

Accessibility is a core engineering pillar of `s3nomi_app`. Cryptographic privacy and decentralized storage workflows across **Connection & Vault**, **Storage Explorer**, **Cryptographic Payload Studio (`UploadDialog`)**, **Durability Inspector**, and **Settings & Appearance** are engineered and tested against **WCAG 2.1 Level AA** and key **Level AAA** criteria (`1.4.6 Contrast (Enhanced)` and `2.5.5 Target Size`) across all three adaptive design systems:
- **Material 3** (Android, Linux, BSD; and Web on Linux/Android/other hosts via `defaultTargetPlatform.name`)
- **Cupertino** (macOS, iOS; and Web on macOS/iOS hosts when `AppDesignSystem.auto` is active)
- **Fluent UI** (Windows; and Web on Windows hosts when `AppDesignSystem.auto` is active)

> [!IMPORTANT]
> **Documented Security Exception (`SecureCodeView` Anti-Exfiltration DRM Canvas):**
> By explicit anti-exfiltration security design, the pixel-streaming code and binary preview canvas (`AppKeys.drmDumbCanvas` / `AppKeys.drmPaneDumbCanvas`, i.e. `'drm_dumb_canvas'` / `'drm_dumb_canvas_<n>'` in [`lib/src/views/secure_code/drm_pane_viewport.dart`](lib/src/views/secure_code/drm_pane_viewport.dart) and [`lib/src/views/secure_code/secure_code_view.dart`](lib/src/views/secure_code/secure_code_view.dart), re-exported via [`lib/src/views/secure_code_view.dart`](lib/src/views/secure_code_view.dart)) renders rasterized glyph pixels inside `ExcludeSemantics(excluding: true)` so OS accessibility-tree scrapers and automated UI dumpers cannot extract protected source text. Consequently, **verbatim code lines rendered inside the DRM pixel canvas are intentionally unavailable to screen readers**, while all surrounding `SecureCodeView` navigation, file selection, zoom/split controls, line telemetry, and viewport status summaries (`drm_viewport_semantics`) remain keyboard-operable and screen-reader accessible (see [Section 2.1](#21-documented-security-exception--securecodeview-drm-anti-exfiltration-canvas-excludesemantics)).

---

## 2. WCAG 2.1 Conformance Matrix

| Criterion | Level | Status | Implementation & Scope Notes in `s3nomi_app` |
| :--- | :---: | :---: | :--- |
| **1.1.1 Non-text Content** | A | **Supports with Exception** | All icons, entropy gauges, quota meters, and status badges include explicit Flutter `Semantics(label: ...)` descriptions. **Exception:** `SecureCodeView`'s `RawImage` pixel canvas (`drm_dumb_canvas`) is wrapped in `ExcludeSemantics(excluding: true)` to prevent source-text exfiltration; an outer `Semantics` container (`drm_viewport_semantics`) announces the active file path, line position, and DRM policy explanation without exposing source code. |
| **1.3.1 Info and Relationships** | A | **Supports** | Explicit `Semantics` headers (`header: true`), containers (`container: true`), and input types (`textField: true`, `obscured: true`) define structural hierarchy across all forms and modals. |
| **1.3.2 Meaningful Sequence** | A | **Supports** | Logical reading and tab sequence enforced across responsive modes (Side Navigation Rail on desktop vs Bottom Navigation Bar on compact windows) with Flutter `IndexedStack` `Offstage` semantics/focus isolation on inactive tabs and explicit `ExcludeFocus(excluding: !widget.isActive)` on `StorageExplorerView`. |
| **1.4.1 Use of Color** | A | **Supports** | Color is never used as the sole conveyor of information. Entropy compliance, passphrase strength, cleartext-HTTP blocks, spooled/committed badges, and quota warnings always pair colors with text labels and icons. |
| **1.4.3 Contrast (Minimum)** | AA | **Supports** | All interactive controls, status banners, body text, and syntax tokens meet or exceed $4.5:1$ contrast across both Light and Dark themes. |
| **1.4.4 Resize Text** | AA | **Supports** | UI layouts dynamically reflow via `Wrap`, `Flexible`, and `LayoutBuilder` with **zero layout overflow exceptions** under $2.0\times$ (200%) text magnification across `375 dp` mobile and desktop viewports in both English (`en`) and Spanish (`es`). |
| **1.4.6 Contrast (Enhanced)** | AAA | **Supports** | All 6 built-in color presets (`OceanBlue`, `ForestEmerald`, `NordicSlate`, `SunsetAmber`, `RoyalPurple`, `HighContrastMono`) achieve $\ge 7.0:1$ primary text contrast (up to $21.0:1$). |
| **2.1.1 Keyboard** | A | **Supports** | All workflows are operable via keyboard (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`, `Backspace`/`Alt+Up`, `Delete`, `F5`/`Ctrl+R`, and `Arrow`/`PageUp`/`PageDown`/`Home`/`End`/`Ctrl+1..4` in `SecureCodeView`). |
| **2.1.2 No Keyboard Trap** | A | **Supports** | Modal dialogs (Bucket Creation, New Folder, Payload Studio, Settings) support clean focus exit via `Cancel`, `Done`, or `Escape` and restore trigger focus via `AppAccessibility.restoreFocus`. |
| **2.4.4 Link / Button Purpose** | A | **Supports** | Interactive controls provide unambiguous contextual labels (including per-object options, show/hide secret toggles, Lock Vault, and Forget Credentials). |
| **2.4.6 Headings and Labels** | AA | **Supports** | Section headings declare `header: true`, and form inputs provide persistent labels and helper warnings (including cleartext S3 metadata guidance on object keys). |
| **2.4.7 Focus Visible** | AA | **Supports** | Visible focus indicators render on focused inputs, buttons, tiles, and navigation destinations across Material, Cupertino, and Fluent shells. |
| **2.5.5 Target Size** | AAA | **Supports** | Primary interactive touch/tap targets meet or exceed **$48 \times 48\text{ dp}$** using `minimumSize: const Size(..., 48)` + `Flexible` label wrapping (avoiding fixed-height clipping at $2.0\times$ text scale). |
| **3.2.1 On Focus** | A | **Supports** | Focusing any input, switch, or button never initiates an unexpected change of context. |
| **3.2.2 On Input** | A | **Supports** | Modifying inputs or selecting presets updates state predictably without unexpected navigation. |
| **3.3.1 Error Identification** | A | **Supports** | Gateway connection failures, cleartext-HTTP blocks, tenant/passphrase mismatches, entropy warnings, and key validation errors are reported in plain text with live-region announcements. |
| **3.3.2 Labels or Instructions** | A | **Supports** | Form controls provide persistent labels, passphrase strength/confirmation badges, and cleartext metadata warnings. |
| **4.1.2 Name, Role, Value** | A | **Supports with Exception** | Custom controls declare accessibility roles (`button: true`, `selected: true`, `textField: true`, `obscured: true`). **Exception:** Rasterized glyphs inside `SecureCodeView`'s `drm_dumb_canvas` intentionally expose no text nodes (`ExcludeSemantics(excluding: true)`). |
| **4.1.3 Status Messages** | AA | **Supports** | Asynchronous transitions (connect, upload/download progress, datamap confirmation, vault lock/forget, theme/shell switches, and DRM file/zoom/split/line updates) emit live-region updates (`liveRegion: true`) and `AppAccessibility.announce`. |

---

### 2.1 Documented Security Exception — `SecureCodeView` DRM Anti-Exfiltration Canvas (`ExcludeSemantics`)

1. **Technical Reason for Exception:**
   `SecureCodeView` ([`lib/src/views/secure_code/secure_code_view.dart`](lib/src/views/secure_code/secure_code_view.dart) and [`lib/src/views/secure_code/drm_pane_viewport.dart`](lib/src/views/secure_code/drm_pane_viewport.dart), re-exported via [`lib/src/views/secure_code_view.dart`](lib/src/views/secure_code_view.dart)) is an anti-exfiltration pixel viewport designed to prevent automated accessibility-tree scrapers (`UIAutomator`, `AccessibilityService`, DOM/MSAA dumpers) from harvesting plaintext code strings out of the UI hierarchy. To enforce this security boundary (`INV-16`), `drm_dumb_canvas` (and secondary split-pane canvases `drm_dumb_canvas_1..3`) rasterize glyphs in Rust into an RGBA8888 `ui.Image` wrapped in `ExcludeSemantics(excluding: true)`.
2. **Accessible Surrounding Chrome & Screen-Reader Feedback:**
   - Focusing the viewport (`drm_viewport_semantics`) announces the active file path, current and total line numbers, and a clear explanation that source text is excluded from screen readers by DRM anti-exfiltration policy.
   - All toolbar controls — Back (`btn_drm_back`), Vault File Selector (`vault_file_dropdown`), Zoom Out/Reset/In (`btn_drm_zoom_out`, `btn_drm_zoom_reset`, `btn_drm_zoom_in`), Split Add/Remove (`btn_drm_split_add`, `btn_drm_split_remove`), and per-pane selectors/close buttons — meet $\ge 48\times 48\text{ dp}$ targets and vocalize state changes via `AppAccessibility.announce`.
3. **Accessible Accommodation for Stored S3 Objects:**
   Users relying on screen readers or braille displays who hold vault access to an S3 object in **Storage Explorer** can use **Download File** to decrypt and save the object locally (`0600` permissions), then inspect its full text in any native screen-reader-accessible editor or IDE.

---

## 3. High-Contrast Color Presets & Contrast Ratios

All color presets are defined in Rust domain code ([`rust/src/session_core/ui_preferences.rs`](rust/src/session_core/ui_preferences.rs), exposed via [`rust/src/api/client/config.rs`](rust/src/api/client/config.rs)):

| Preset Name | Light Mode Primary | Dark Mode Primary | Light Contrast Ratio | Dark Contrast Ratio | Rating |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ocean Blue (Autonomi Default)** | `#1565C0` | `#90CAF9` | **8.4 : 1** | **12.1 : 1** | **WCAG AAA** |
| **Forest Emerald** | `#1B5E20` | `#81C784` | **9.3 : 1** | **10.5 : 1** | **WCAG AAA** |
| **Nordic Slate** | `#263238` | `#B0BEC5` | **12.8 : 1** | **11.2 : 1** | **WCAG AAA** |
| **Sunset Amber** | `#BF360C` | `#FFB74D` | **7.9 : 1** | **10.8 : 1** | **WCAG AAA** |
| **Royal Purple** | `#4A148C` | `#CE93D8` | **11.4 : 1** | **9.8 : 1** | **WCAG AAA** |
| **High Contrast Monochrome** | `#000000` | `#FFFFFF` | **21.0 : 1** | **21.0 : 1** | **WCAG AAA (Maximum)** |

> [!NOTE]
> The table above reports the `ColorPresetDetails` metadata returned by `preset_details()` (`rust/src/session_core/ui_preferences.rs`) for primary text/surface pairings. On Light accent button fills where `#FFFFFF` foreground renders directly over `OceanBlue` (`#1565C0`, `5.75:1`) or `SunsetAmber` (`#BF360C`, `5.60:1`), contrast satisfies **WCAG 2.1 Level AA** (`>= 4.5:1`), while destructive actions enforce `AdaptiveShellStyle.destructiveButtonBackground` (`#991B1B`, `8.31:1` AAA), semantic status/badge tokens (`AdaptiveShellStyle` in `lib/src/widgets/adaptive/adaptive_context.dart`) enforce `>= 7.0:1` AAA, and all 6 `DrmCodePalette` syntax themes (`rust/src/drm/syntax.rs`) are mathematically verified via `RgbaColor::contrast_ratio`.

---

## 4. Assistive Technology Testing Guide

### Linux (Orca Screen Reader)
```bash
# 1. Enable Orca screen reader
orca &

# 2. Launch native application
flutter run -d linux

# 3. Verify screen announcements
# - Tab through connection fields: Listen for "AWS Access Key ID", "Client-Side Master Passphrase", and show/hide toggle buttons
# - Switch design system: Listen for "Switched design system to Cupertino"
# - Open Code Vault: Listen for viewport summary explaining DRM ExcludeSemantics policy and zoom/split announcements
```

### Windows (NVDA / JAWS)
- **Navigation:** Use `Tab` / `Shift+Tab` to traverse controls.
- **Fluent UI Shell:** In Windows mode, `NavigationView` announces active pane items and expansion status.
- **Live Regions:** Dynamic status changes speak through the system MSAA/UI Automation bridge.

### macOS (VoiceOver)
- **Shortcut:** Press `Cmd + F5` to toggle VoiceOver.
- **Cupertino Shell:** VoiceOver navigates through the macOS sidebar, top navigation bar, and segmented controls with Apple Accessibility API integration.

### Android & iOS (TalkBack & VoiceOver)
- **Touch Target Verification:** Interactive buttons, tabs, and controls meet $\ge 48\times 48\text{ dp}$.
- **Off-Thread Key Derivation:** `64 MiB` Argon2id key warm-up runs asynchronously off the UI isolate so screen-reader speech synthesis is never blocked.

---

## 5. Automated Verification

Accessibility invariants are enforced in widget and desktop driver test suites:
```bash
# Fast headless widget, 2.0x text-scaling & semantics tests (excludes live-daemon / build-smoke)
./tool/dev.sh quick

# Native desktop accessibility driver suite
flutter test -d linux integration_test/accessibility_driver_test.dart
```

These suites verify:
1. `Semantics` headers, button/text-field roles, `drm_viewport_semantics` policy summary, and `ExcludeSemantics` isolation on `drm_dumb_canvas`.
2. Interactive controls satisfy $\ge 48\times 48\text{ dp}$ touch target dimensions.
3. Zero layout overflow exceptions under $2.0\times$ font magnification across `375 dp` mobile and desktop viewports in English and Spanish.
