pub mod client;
pub mod drm;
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

#[cfg(target_family = "wasm")]
fn create_capped_wasm_worker_pool() -> flutter_rust_bridge::for_generated::SimpleThreadPool {
    use flutter_rust_bridge::for_generated::{js_sys, wasm_bindgen::JsValue, SimpleThreadPool};

    let global = js_sys::global();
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

    SimpleThreadPool::new(Some(worker_count), None, None, None).unwrap_or_else(|_| {
        SimpleThreadPool::new(Some(1), None, None, None)
            .expect("Failed to initialize capped WASM WorkerPool")
    })
}

#[cfg(target_family = "wasm")]
thread_local! {
    static S3NOMI_WASM_THREAD_POOL: flutter_rust_bridge::for_generated::SimpleThreadPool =
        create_capped_wasm_worker_pool();
}

#[cfg(not(target_family = "wasm"))]
type S3nomiBridgeThreadPool = flutter_rust_bridge::for_generated::SimpleThreadPool;

#[cfg(target_family = "wasm")]
type S3nomiBridgeThreadPool =
    &'static std::thread::LocalKey<flutter_rust_bridge::for_generated::SimpleThreadPool>;

#[cfg(not(target_family = "wasm"))]
fn create_bridge_handler() -> flutter_rust_bridge::DefaultHandler<S3nomiBridgeThreadPool> {
    flutter_rust_bridge::DefaultHandler::new_simple(Default::default())
}

#[cfg(target_family = "wasm")]
fn create_bridge_handler() -> flutter_rust_bridge::DefaultHandler<S3nomiBridgeThreadPool> {
    flutter_rust_bridge::DefaultHandler::new_simple(&S3NOMI_WASM_THREAD_POOL)
}

pub static FLUTTER_RUST_BRIDGE_HANDLER: std::sync::LazyLock<
    flutter_rust_bridge::DefaultHandler<S3nomiBridgeThreadPool>,
> = std::sync::LazyLock::new(create_bridge_handler);

#[cfg(test)]
mod tests {
    use super::resolve_wasm_worker_pool_size;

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
