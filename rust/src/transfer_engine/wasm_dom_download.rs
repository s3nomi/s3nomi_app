#[cfg(target_arch = "wasm32")]
use crate::errors::S3nomiError;
#[cfg(target_arch = "wasm32")]
use crate::s3_utils::sanitize_download_filename;

/// Triggers a browser file download on `wasm32` via a temporary `Blob` + `<a download>` element,
/// revoking the object URL after 30s (`30.12`).
#[cfg(target_arch = "wasm32")]
pub fn trigger_wasm_browser_download(
    payload_bytes: &[u8],
    target_path: &str,
) -> Result<(), S3nomiError> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;

    let raw_name = std::path::Path::new(target_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(target_path);
    let download_name = sanitize_download_filename(raw_name);

    let global = js_sys::global();
    let doc = js_sys::Reflect::get(&global, &JsValue::from_str("document"))
        .ok()
        .filter(|d| d.is_object() && !d.is_null() && !d.is_undefined())
        .ok_or_else(|| {
            S3nomiError::internal(
                "Browser DOM document is unavailable in Worker context; use downloadObjectToPayload and triggerBrowserDownload on the main UI thread",
            )
        })?;
    let create_el_fn = js_sys::Reflect::get(&doc, &JsValue::from_str("createElement"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| S3nomiError::internal("document.createElement is unavailable"))?;

    let u8_array = js_sys::Uint8Array::new_with_length(payload_bytes.len() as u32);
    u8_array.copy_from(payload_bytes);

    // Invoke optional `@visibleForTesting` Chrome download observer hook when installed
    // (`globalThis.__s3nomiTestDownloadHook(targetPath, chunkIndex, chunkBytes, isComplete, totalBytes, blake3Hex)`).
    if let Ok(hook_val) =
        js_sys::Reflect::get(&global, &JsValue::from_str("__s3nomiTestDownloadHook"))
    {
        if let Ok(hook_fn) = hook_val.dyn_into::<js_sys::Function>() {
            let blake3_hex = blake3::hash(payload_bytes).to_hex().to_string();
            let args = js_sys::Array::new();
            args.push(&JsValue::from_str(target_path));
            args.push(&JsValue::from_f64(0.0));
            args.push(&u8_array);
            args.push(&JsValue::from_bool(true));
            args.push(&JsValue::from_f64(payload_bytes.len() as f64));
            args.push(&JsValue::from_str(&blake3_hex));
            let _ = js_sys::Reflect::apply(&hook_fn, &global, &args);
        }
    }

    let parts = js_sys::Array::new();
    parts.push(&u8_array);

    let blob_opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &blob_opts,
        &JsValue::from_str("type"),
        &JsValue::from_str("application/octet-stream"),
    );

    let blob_ctor = js_sys::Reflect::get(&global, &JsValue::from_str("Blob"))
        .map_err(|_| S3nomiError::internal("Browser Blob API is unavailable"))?;
    let blob_ctor_fn = blob_ctor
        .dyn_ref::<js_sys::Function>()
        .ok_or_else(|| S3nomiError::internal("Browser Blob constructor is unavailable"))?;

    let blob_args = js_sys::Array::of2(&parts, &blob_opts);
    let blob = js_sys::Reflect::construct(blob_ctor_fn, &blob_args)
        .map_err(|_| S3nomiError::internal("Failed to construct download Blob"))?;

    let url_obj = js_sys::Reflect::get(&global, &JsValue::from_str("URL"))
        .map_err(|_| S3nomiError::internal("Browser URL API is unavailable"))?;
    let create_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("createObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| S3nomiError::internal("URL.createObjectURL is unavailable"))?;
    let revoke_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("revokeObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok());

    let object_url = create_obj_url
        .call1(&url_obj, &blob)
        .map_err(|_| S3nomiError::internal("URL.createObjectURL failed"))?;

    let click_result: Result<(), S3nomiError> = (|| {
        let anchor = create_el_fn
            .call1(&doc, &JsValue::from_str("a"))
            .map_err(|_| S3nomiError::internal("Failed to create download anchor element"))?;
        let _ = js_sys::Reflect::set(&anchor, &JsValue::from_str("href"), &object_url);
        let _ = js_sys::Reflect::set(
            &anchor,
            &JsValue::from_str("download"),
            &JsValue::from_str(&download_name),
        );
        let body = js_sys::Reflect::get(&doc, &JsValue::from_str("body")).ok();
        let appended = if let Some(ref b) = body {
            if b.is_object() && !b.is_null() {
                js_sys::Reflect::get(b, &JsValue::from_str("appendChild"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                    .and_then(|f| f.call1(b, &anchor).ok())
                    .is_some()
            } else {
                false
            }
        } else {
            false
        };
        let click_fn = js_sys::Reflect::get(&anchor, &JsValue::from_str("click"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .ok_or_else(|| S3nomiError::internal("Anchor click method is unavailable"))?;
        let click_res = click_fn
            .call0(&anchor)
            .map(|_| ())
            .map_err(|_| S3nomiError::internal("Anchor click invocation failed"));
        if appended {
            if let Some(ref b) = body {
                if let Some(remove_fn) = js_sys::Reflect::get(b, &JsValue::from_str("removeChild"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                {
                    let _ = remove_fn.call1(b, &anchor);
                }
            }
        }
        click_res
    })();

    if let Err(err) = click_result {
        if let Some(revoke_fn) = revoke_obj_url {
            let _ = revoke_fn.call1(&url_obj, &object_url);
        }
        return Err(err);
    }

    if let Some(revoke_fn) = revoke_obj_url {
        let scheduled = js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .and_then(|set_timeout_fn| {
                let bound_revoke = revoke_fn.bind1(&url_obj, &object_url);
                set_timeout_fn
                    .call2(&global, &bound_revoke, &JsValue::from_f64(30_000.0))
                    .ok()
            })
            .is_some();
        if !scheduled {
            let _ = revoke_fn.call1(&url_obj, &object_url);
        }
    }

    Ok(())
}
