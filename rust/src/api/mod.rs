pub mod client;
pub mod payload;

/// Resolves the bounded Web Worker pool size for `wasm32` targets so mobile browsers
/// (especially iOS/iPadOS WebKit) never over-allocate Dedicated Workers against shared WASM
/// memory, high-core desktop CPUs do not eagerly spawn dozens of idle workers, and privacy
/// browsers hiding `navigator.hardwareConcurrency` (`None` / `0`) never panic.
#[flutter_rust_bridge::frb(ignore)]
pub fn resolve_wasm_worker_pool_size(
    user_agent: &str,
    hardware_concurrency: Option<usize>,
    device_memory_gb: Option<f64>,
    max_touch_points: u32,
) -> usize {
    let ua = user_agent.to_ascii_lowercase();
    let is_ipados_desktop_ua = ua.contains("macintosh") && max_touch_points > 1;
    let is_mobile_ua = ua.contains("iphone")
        || ua.contains("ipad")
        || ua.contains("ipod")
        || ua.contains("android")
        || ua.contains("mobile")
        || ua.contains("crios")
        || ua.contains("fxios")
        || is_ipados_desktop_ua;
    let is_low_memory = device_memory_gb.is_some_and(|gb| gb > 0.0 && gb <= 4.0);

    if is_mobile_ua || is_low_memory {
        match hardware_concurrency.filter(|&c| c > 0) {
            Some(cores) => cores.clamp(1, 2),
            None => 2,
        }
    } else {
        match hardware_concurrency.filter(|&c| c > 0) {
            Some(cores) => cores.clamp(2, 4),
            None => 4,
        }
    }
}

#[cfg(any(target_family = "wasm", test))]
fn join_worker_script_url(base_url: &str, relative_path: &str) -> Option<String> {
    url::Url::parse(base_url)
        .ok()
        .and_then(|base| base.join(relative_path).ok())
        .map(String::from)
}

#[cfg(all(feature = "frb-ffi", target_family = "wasm"))]
fn resolve_wasm_worker_script_src(
    global: &flutter_rust_bridge::for_generated::wasm_bindgen::JsValue,
) -> String {
    use flutter_rust_bridge::for_generated::{
        js_sys,
        wasm_bindgen::{JsCast, JsValue},
    };

    if let Some(doc) = js_sys::Reflect::get(global, &JsValue::from_str("document"))
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_null())
    {
        if let Some(src) = js_sys::Reflect::get(&doc, &JsValue::from_str("currentScript"))
            .ok()
            .filter(|v| !v.is_undefined() && !v.is_null())
            .and_then(|cs| js_sys::Reflect::get(&cs, &JsValue::from_str("src")).ok())
            .and_then(|v| v.as_string())
            .filter(|s| !s.is_empty() && s.contains("rust_lib_s3nomi_app"))
        {
            return src;
        }

        if let Ok(qs_val) = js_sys::Reflect::get(&doc, &JsValue::from_str("querySelector")) {
            if let Some(qs_fn) = qs_val.dyn_ref::<js_sys::Function>() {
                if let Ok(el) = qs_fn.call1(
                    &doc,
                    &JsValue::from_str("script[src*=\"rust_lib_s3nomi_app.js\"]"),
                ) {
                    if !el.is_undefined() && !el.is_null() {
                        if let Some(src) = js_sys::Reflect::get(&el, &JsValue::from_str("src"))
                            .ok()
                            .and_then(|v| v.as_string())
                            .filter(|s| !s.is_empty())
                        {
                            return src;
                        }
                    }
                }
            }
        }

        if let Some(base_uri) = js_sys::Reflect::get(&doc, &JsValue::from_str("baseURI"))
            .ok()
            .and_then(|v| v.as_string())
            .filter(|s| !s.is_empty())
        {
            if let Some(resolved) = join_worker_script_url(&base_uri, "pkg/rust_lib_s3nomi_app.js")
            {
                return resolved;
            }
        }
    }

    if let Some(loc) = js_sys::Reflect::get(global, &JsValue::from_str("location"))
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_null())
    {
        if let Some(href) = js_sys::Reflect::get(&loc, &JsValue::from_str("href"))
            .ok()
            .and_then(|v| v.as_string())
            .filter(|s| !s.is_empty())
        {
            if href.contains("rust_lib_s3nomi_app") && href.ends_with(".js") {
                return href;
            }
            if let Some(resolved) = join_worker_script_url(&href, "pkg/rust_lib_s3nomi_app.js") {
                return resolved;
            }
        }
    }

    "pkg/rust_lib_s3nomi_app.js".to_string()
}

#[cfg(all(feature = "frb-ffi", target_family = "wasm"))]
fn create_capped_wasm_worker_pool() -> flutter_rust_bridge::for_generated::SimpleThreadPool {
    use flutter_rust_bridge::for_generated::{
        js_sys,
        wasm_bindgen::{self, JsValue},
        SimpleThreadPool,
    };

    let global = js_sys::global();
    let script_src = Some(resolve_wasm_worker_script_src(&global));
    let nav_opt = js_sys::Reflect::get(&global, &JsValue::from_str("navigator"))
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_null());

    let user_agent = nav_opt
        .as_ref()
        .and_then(|nav| js_sys::Reflect::get(nav, &JsValue::from_str("userAgent")).ok())
        .and_then(|v| v.as_string())
        .unwrap_or_default();

    let hardware_concurrency = nav_opt
        .as_ref()
        .and_then(|nav| js_sys::Reflect::get(nav, &JsValue::from_str("hardwareConcurrency")).ok())
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v >= 1.0)
        .map(|v| v as usize);

    let device_memory_gb = nav_opt
        .as_ref()
        .and_then(|nav| js_sys::Reflect::get(nav, &JsValue::from_str("deviceMemory")).ok())
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0);

    let max_touch_points = nav_opt
        .as_ref()
        .and_then(|nav| js_sys::Reflect::get(nav, &JsValue::from_str("maxTouchPoints")).ok())
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u32)
        .unwrap_or(0);

    let worker_count = resolve_wasm_worker_pool_size(
        &user_agent,
        hardware_concurrency,
        device_memory_gb,
        max_touch_points,
    );

    // Always supply an explicit CSP-safe `script_src` resolved without `js_sys::eval` so
    // `flutter_rust_bridge`'s fallback `web_utils::script_path()` (`eval`) is never invoked
    // under strict hash-free `script-src 'self' 'wasm-unsafe-eval'` CSP (`36.1`).
    SimpleThreadPool::new(Some(worker_count), script_src.clone(), None, None)
        .or_else(|_| SimpleThreadPool::new(Some(1), script_src.clone(), None, None))
        .or_else(|_| SimpleThreadPool::new(Some(0), script_src, None, None))
        .unwrap_or_else(|err| wasm_bindgen::throw_val(err))
}

#[cfg(all(feature = "frb-ffi", target_family = "wasm"))]
thread_local! {
    static S3NOMI_WASM_THREAD_POOL: flutter_rust_bridge::for_generated::SimpleThreadPool =
        create_capped_wasm_worker_pool();
}

#[cfg(all(feature = "frb-ffi", not(target_family = "wasm")))]
type S3nomiBridgeThreadPool = flutter_rust_bridge::for_generated::SimpleThreadPool;

#[cfg(all(feature = "frb-ffi", target_family = "wasm"))]
type S3nomiBridgeThreadPool =
    &'static std::thread::LocalKey<flutter_rust_bridge::for_generated::SimpleThreadPool>;

#[cfg(all(feature = "frb-ffi", not(target_family = "wasm")))]
fn create_bridge_handler() -> flutter_rust_bridge::DefaultHandler<S3nomiBridgeThreadPool> {
    flutter_rust_bridge::DefaultHandler::new_simple(Default::default())
}

#[cfg(all(feature = "frb-ffi", target_family = "wasm"))]
fn create_bridge_handler() -> flutter_rust_bridge::DefaultHandler<S3nomiBridgeThreadPool> {
    flutter_rust_bridge::DefaultHandler::new_simple(&S3NOMI_WASM_THREAD_POOL)
}

#[cfg(feature = "frb-ffi")]
pub static FLUTTER_RUST_BRIDGE_HANDLER: std::sync::LazyLock<
    flutter_rust_bridge::DefaultHandler<S3nomiBridgeThreadPool>,
> = std::sync::LazyLock::new(create_bridge_handler);

#[cfg(test)]
mod tests {
    use super::{join_worker_script_url, resolve_wasm_worker_pool_size};

    #[test]
    fn test_join_worker_script_url_resolves_root_and_subpath_bases_without_eval() {
        assert_eq!(
            join_worker_script_url(
                "https://app.s3nomi.example.com/",
                "pkg/rust_lib_s3nomi_app.js"
            )
            .as_deref(),
            Some("https://app.s3nomi.example.com/pkg/rust_lib_s3nomi_app.js")
        );
        assert_eq!(
            join_worker_script_url(
                "https://app.s3nomi.example.com/vault/index.html",
                "pkg/rust_lib_s3nomi_app.js",
            )
            .as_deref(),
            Some("https://app.s3nomi.example.com/vault/pkg/rust_lib_s3nomi_app.js")
        );
        assert_eq!(
            join_worker_script_url("not-a-valid-url", "pkg/rust_lib_s3nomi_app.js"),
            None
        );
    }

    #[test]
    fn test_resolve_wasm_worker_pool_size_caps_mobile_and_desktop_safely() {
        // Mobile Safari on iPhone (6 cores) -> capped to 2 workers
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
                Some(6),
                None,
                5,
            ),
            2
        );
        // Single-core mobile WebView -> 1 worker
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (Linux; Android 14; Pixel) Mobile Chrome/131.0",
                Some(1),
                Some(2.0),
                5,
            ),
            1
        );
        // iPadOS Safari in desktop-class UA mode ("Macintosh" + maxTouchPoints > 1) -> capped to 2
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
                Some(8),
                None,
                5,
            ),
            2
        );
        // Low-memory desktop/Chromebook device (deviceMemory <= 4 GiB) -> capped to 2
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (X11; CrOS x86_64) Chrome/131.0",
                Some(8),
                Some(4.0),
                0,
            ),
            2
        );
        // High-core desktop workstation (32 cores) -> capped to 4 workers
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0",
                Some(32),
                Some(32.0),
                0,
            ),
            4
        );
        // Privacy-hardened browser where hardwareConcurrency is undefined (None / Some(0)) -> never panics
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
                None,
                None,
                0,
            ),
            4
        );
        assert_eq!(
            resolve_wasm_worker_pool_size(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) Mobile",
                Some(0),
                None,
                5,
            ),
            2
        );
    }
}
