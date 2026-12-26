use rust_lib_s3nomi_app::api::client::diagnostics::redact_diagnostic_text;
use rust_lib_s3nomi_app::api::client::{MaintenanceWindowState, MaintenanceWindowStatus};
use rust_lib_s3nomi_app::s3_client::S3HttpClient;
use rust_lib_s3nomi_app::s3_utils::{
    sanitize_diagnostic_multiline_text, sanitize_diagnostic_single_line_text,
    sanitize_wire_error_text,
};
use serde::Serialize;

/// Maximum length printed per untrusted single-line field to stdout/stderr.
const MAX_TERMINAL_FIELD_BYTES: usize = 1024;

/// Sanitizes untrusted remote text (`key`, `version_id`, `etag`, `deactivation_reason`, notice
/// fields, filenames) against ANSI/ECMA-48 escapes, C0/C1 controls, bidi overrides, and
/// zero-width spoofing codepoints before writing to stdout or stderr (`36.2`).
pub fn scrub(raw: &str) -> String {
    let single = sanitize_diagnostic_single_line_text(raw);
    sanitize_wire_error_text(&single, MAX_TERMINAL_FIELD_BYTES)
}

/// Redacts credentials, URL `user:pass@` userinfo, `#fragment` secrets, auth headers, and raw
/// 256-bit keys AND sanitizes single-line ANSI/C1/bidi controls (`36.2`).
pub fn scrub_diagnostic_inline(raw: &str) -> String {
    let redacted = redact_diagnostic_text(raw.to_string());
    scrub(&redacted)
}

/// Redacts secrets/URL credentials and sanitizes untrusted multiline error diagnostics for stderr (`36.2`).
pub fn scrub_error(raw: &str) -> String {
    let redacted = redact_diagnostic_text(raw.to_string());
    sanitize_diagnostic_multiline_text(&redacted)
}

/// Formats a concise zero-PII maintenance stderr advisory when `status` is `Active`.
pub fn format_maintenance_advisory_line(status: &MaintenanceWindowStatus) -> Option<String> {
    if status.state != MaintenanceWindowState::Active {
        return None;
    }
    let start = scrub(&status.starts_at_zulu);
    let end = scrub(&status.ends_at_zulu);
    if start.is_empty() || end.is_empty() {
        return None;
    }
    Some(format!(
        "ADVISORY [maintenance]: scheduled window {start} - {end} (UTC Zulu) — run `s3nomi-cli manifest export` and store your manifest backup in a safe offline place"
    ))
}

/// Emits the active scheduled maintenance stderr advisory for `http_client`'s endpoint origin,
/// keeping stdout clean for `--json` consumers.
pub fn emit_maintenance_advisory_if_active(http_client: &S3HttpClient) {
    if let Some(status) = http_client.maintenance_window_status() {
        if let Some(line) = format_maintenance_advisory_line(&status) {
            eprintln!("{line}");
        }
    }
}

/// Emits any gateway `x-s3nomi-pending-notices`, `x-s3nomi-deactivation-reason`, or active
/// `x-s3nomi-maintenance` advisories observed on `http_client` to stderr.
pub fn emit_advisories_from_client(http_client: &S3HttpClient) {
    emit_maintenance_advisory_if_active(http_client);
    let adv = http_client.advisory_headers();
    if let Some(reason) = adv.deactivation_reason.as_deref() {
        let clean = scrub(reason);
        if !clean.is_empty() {
            eprintln!("ADVISORY [gateway]: deactivation_reason={clean}");
        }
    }
    if let Some(pending) = adv.pending_notices {
        if pending > 0 {
            eprintln!(
                "ADVISORY [notices]: {pending} pending statutory/account notice(s) — run `s3nomi-cli notices` to review"
            );
        }
    }
}

/// Prints a serializable value as pretty JSON when `json_mode == true`.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("Failed serializing JSON output: {e}"))?;
    println!("{text}");
    Ok(())
}

/// Unambiguous 256-word ASCII phonetic list for deterministic 3-word visual fingerprints.
const FINGERPRINT_WORDS: [&str; 256] = [
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple", "apron", "arbor",
    "arrow", "aspen", "aster", "atlas", "atoll", "auger", "aurora", "avocado", "azalea", "badge",
    "badger", "bamboo", "banjo", "banyan", "barley", "basalt", "basin", "beacon", "beaver",
    "beech", "beetle", "belfry", "beryl", "birch", "bison", "blade", "bluff", "boulder", "bramble",
    "brass", "breeze", "briar", "bridge", "brook", "brush", "buckeye", "buffalo", "bulrush",
    "burlap", "butte", "cactus", "cairn", "calico", "camel", "canopy", "canyon", "caper",
    "caribou", "carve", "cascade", "cedar", "celery", "chalet", "chalk", "chamois", "cherry",
    "chestnut", "chime", "cinder", "citron", "clay", "cliff", "clover", "cobalt", "cobble",
    "cocoa", "comet", "compass", "condor", "conifer", "copper", "coral", "cornet", "cotton",
    "cougar", "cove", "coyote", "crane", "creek", "crest", "cricket", "crocus", "crow", "crystal",
    "cypress", "dahlia", "daisy", "dapple", "dawn", "deer", "delta", "desert", "dew", "diadem",
    "dingo", "dogwood", "dolphin", "dove", "dragon", "drift", "drizzle", "druid", "dune", "dusk",
    "eagle", "echo", "eddy", "egret", "elder", "elm", "emerald", "ember", "ermine", "estuary",
    "falcon", "fallow", "fawn", "feather", "fennel", "fern", "ferret", "fiddle", "field", "fig",
    "finch", "fir", "fjord", "flame", "flax", "flicker", "flint", "flora", "flute", "fog",
    "forest", "forge", "fossil", "fox", "frigate", "frost", "fungus", "furnace", "gale", "galley",
    "garden", "garnet", "gazelle", "gecko", "geyser", "ginger", "glacier", "glade", "glen",
    "glint", "gopher", "gorge", "granite", "grape", "gravel", "grebe", "griddle", "griffin",
    "grouse", "grove", "gull", "harbor", "hare", "harp", "harvest", "hawk", "hazel", "heath",
    "hedge", "hemlock", "heron", "hickory", "hill", "hollow", "holly", "honey", "horizon",
    "hornet", "hound", "huckle", "hyacinth", "ibex", "icicle", "iguana", "indigo", "ink", "iris",
    "iron", "island", "ivory", "ivy", "jackal", "jade", "jaguar", "jasper", "jay", "juniper",
    "kestrel", "kettle", "kinglet", "kodiak", "lagoon", "larch", "lark", "laurel", "lava",
    "lavender", "leaf", "ledge", "lemur", "lichen", "lilac", "linden", "linnet", "lion", "lizard",
    "loam", "lobster", "locust", "lodge", "lotus", "lupine", "lynx", "magpie", "mahogany",
    "mallard", "mango", "mantis", "maple", "marble", "marmot", "marsh", "marten", "meadow",
    "melon", "mercury", "mesa", "meteor", "mica", "mink", "minnow", "mist",
];

/// Computes a deterministic 3-word visual fingerprint from a 32-byte digest (`word0-word1-word2`).
pub fn three_word_fingerprint(digest: &[u8; 32]) -> String {
    let w0 = FINGERPRINT_WORDS[digest[0] as usize];
    let w1 = FINGERPRINT_WORDS[digest[1] as usize];
    let w2 = FINGERPRINT_WORDS[digest[2] as usize];
    format!("{w0}-{w1}-{w2}")
}
