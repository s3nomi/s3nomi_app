use crate::errors::S3nomiError;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn cancellable_sleep(dur: Duration, cancel_flag: &AtomicBool) -> bool {
    if cancel_flag.load(Ordering::Acquire) {
        return true;
    }
    let step = Duration::from_millis(20);
    let mut remaining = dur;
    while !remaining.is_zero() {
        let slice = remaining.min(step);
        std::thread::sleep(slice);
        if cancel_flag.load(Ordering::Acquire) {
            return true;
        }
        remaining = remaining.saturating_sub(slice);
    }
    false
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn cancellable_sleep(dur: Duration, cancel_flag: &AtomicBool) -> bool {
    if cancel_flag.load(Ordering::Acquire) {
        return true;
    }
    if dur.is_zero() {
        return false;
    }

    let step = Duration::from_millis(20);
    let mut remaining = dur;

    // In FRB's Web Worker pool (with Cross-Origin-Isolation enabled by mini-coi.js),
    // `Atomics.wait` on a 4-byte `SharedArrayBuffer` suspends the worker thread
    // with 0% CPU spin while checking `cancel_flag` every 20ms.
    let global = js_sys::global();
    let is_worker = js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("document"))
        .map(|v| v.is_undefined() || v.is_null())
        .unwrap_or(true);
    let wait_resources = if is_worker {
        js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("Atomics"))
            .ok()
            .filter(|a| !a.is_undefined() && !a.is_null())
            .and_then(|atomics| {
                let wait_val =
                    js_sys::Reflect::get(&atomics, &wasm_bindgen::JsValue::from_str("wait"))
                        .ok()?;
                if !wait_val.is_function() {
                    return None;
                }
                let sab_ctor = js_sys::Reflect::get(
                    &global,
                    &wasm_bindgen::JsValue::from_str("SharedArrayBuffer"),
                )
                .ok()?;
                if !sab_ctor.is_function() {
                    return None;
                }
                let sab_ctor_fn: js_sys::Function = sab_ctor.into();
                let sab_args = js_sys::Array::of1(&wasm_bindgen::JsValue::from_f64(4.0));
                let sab_val = js_sys::Reflect::construct(&sab_ctor_fn, &sab_args).ok()?;
                let sab: js_sys::SharedArrayBuffer = sab_val.into();
                let wait_fn: js_sys::Function = wait_val.into();
                let i32_arr = js_sys::Int32Array::new(&sab);
                Some((atomics, wait_fn, i32_arr))
            })
    } else {
        None
    };

    while !remaining.is_zero() {
        let slice = remaining.min(step);
        let slice_ms = slice.as_millis().max(1) as f64;
        let slept_via_atomics =
            if let Some((ref atomics, ref wait_fn, ref i32_arr)) = wait_resources {
                let args = js_sys::Array::new();
                args.push(i32_arr.as_ref());
                args.push(&wasm_bindgen::JsValue::from_f64(0.0));
                args.push(&wasm_bindgen::JsValue::from_f64(0.0));
                args.push(&wasm_bindgen::JsValue::from_f64(slice_ms));
                js_sys::Reflect::apply(wait_fn, atomics, &args).is_ok()
            } else {
                false
            };

        if !slept_via_atomics {
            let deadline = js_sys::Date::now() + slice_ms;
            while js_sys::Date::now() < deadline {
                if cancel_flag.load(Ordering::Acquire) {
                    return true;
                }
                std::hint::spin_loop();
            }
        }

        if cancel_flag.load(Ordering::Acquire) {
            return true;
        }
        remaining = remaining.saturating_sub(slice);
    }
    false
}

fn endpoint_cancel_registry() -> &'static Mutex<BTreeMap<String, Arc<AtomicBool>>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn current_endpoint_cancel_flag(endpoint: &str) -> Arc<AtomicBool> {
    let clean = endpoint.trim().trim_end_matches('/').to_string();
    if clean.is_empty() {
        return Arc::new(AtomicBool::new(false));
    }
    let mut guard = endpoint_cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(existing) = guard.get(&clean) {
        if !existing.load(Ordering::Acquire) {
            return existing.clone();
        }
    }
    let fresh = Arc::new(AtomicBool::new(false));
    guard.insert(clean, fresh.clone());
    fresh
}

pub fn cancel_endpoint_transfers(endpoint: &str) -> Arc<AtomicBool> {
    let clean = endpoint.trim().trim_end_matches('/').to_string();
    let fresh = Arc::new(AtomicBool::new(false));
    if clean.is_empty() {
        return fresh;
    }
    let mut guard = endpoint_cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(prev) = guard.insert(clean, fresh.clone()) {
        prev.store(true, Ordering::Release);
    }
    fresh
}

/// Executes `worker_fn` across `items` with bounded concurrency on Native targets
/// (`1..=max_workers` scoped OS threads pulling from a lock-free `AtomicUsize` cursor)
/// and sequential execution inside the caller's Web Worker on `wasm32`.
///
/// Stops immediately on the first `Err(S3nomiError)`, `cancel_flag == true` (returning
/// `S3nomiError::cancelled()`), or worker panic (signaling sibling workers via an RAII
/// `AbortOnDrop` guard before propagating).
pub fn run_cancellable_work_queue<T, F>(
    items: &[T],
    max_workers: usize,
    cancel_flag: &AtomicBool,
    worker_fn: F,
) -> Result<(), S3nomiError>
where
    T: Sync,
    F: Fn(&T) -> Result<(), S3nomiError> + Sync,
{
    if items.is_empty() {
        return Ok(());
    }

    #[cfg(target_arch = "wasm32")]
    {
        let _ = max_workers;
        for item in items {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(S3nomiError::cancelled());
            }
            worker_fn(item)?;
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::sync::atomic::AtomicUsize;

        struct AbortOnDrop<'a> {
            abort: &'a AtomicBool,
            armed: bool,
        }

        impl Drop for AbortOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.abort.store(true, Ordering::Release);
                }
            }
        }

        let workers = items.len().min(max_workers.max(1));
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_err: Mutex<Option<S3nomiError>> = Mutex::new(None);
        let next_ref = &next;
        let abort_ref = &abort;
        let err_ref = &first_err;
        let worker_ref = &worker_fn;

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(move || loop {
                    if abort_ref.load(Ordering::Acquire) {
                        break;
                    }

                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else {
                        break;
                    };

                    if cancel_flag.load(Ordering::Acquire) {
                        abort_ref.store(true, Ordering::Release);
                        let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                        if guard.is_none() {
                            *guard = Some(S3nomiError::cancelled());
                        }
                        break;
                    }

                    let mut panic_guard = AbortOnDrop {
                        abort: abort_ref,
                        armed: true,
                    };
                    let res = worker_ref(item);
                    panic_guard.armed = false;

                    if let Err(e) = res {
                        abort_ref.store(true, Ordering::Release);
                        let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        break;
                    }
                });
            }
        });

        if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(err);
        }
        Ok(())
    }
}
