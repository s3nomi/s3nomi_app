use crate::errors::S3nomiError;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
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

const MAX_RECENTLY_CANCELLED_GROUPS: usize = 512;

#[derive(Default)]
struct CancelRegistry {
    endpoint_flags: BTreeMap<String, Arc<AtomicBool>>,
    bucket_flags: BTreeMap<(String, String), Arc<AtomicBool>>,
    group_entries: BTreeMap<String, GroupCancelEntry>,
    endpoint_children: BTreeMap<String, Vec<Weak<AtomicBool>>>,
    bucket_children: BTreeMap<(String, String), Vec<Weak<AtomicBool>>>,
    recently_cancelled_groups: VecDeque<String>,
}

struct GroupCancelEntry {
    endpoint: String,
    bucket: String,
    flag: Arc<AtomicBool>,
}

impl CancelRegistry {
    fn record_cancelled_group(&mut self, group_id: &str) {
        if self.recently_cancelled_groups.iter().any(|g| g == group_id) {
            return;
        }
        if self.recently_cancelled_groups.len() >= MAX_RECENTLY_CANCELLED_GROUPS {
            self.recently_cancelled_groups.pop_front();
        }
        self.recently_cancelled_groups
            .push_back(group_id.to_string());
    }

    fn push_weak(list: &mut Vec<Weak<AtomicBool>>, flag: &Arc<AtomicBool>) {
        list.retain(|w| w.strong_count() > 0);
        let ptr = Arc::as_ptr(flag);
        if !list.iter().any(|w| w.as_ptr() == ptr) {
            list.push(Arc::downgrade(flag));
        }
    }
}

fn normalize_endpoint(endpoint: &str) -> String {
    endpoint.trim().trim_end_matches('/').to_string()
}

fn normalize_bucket(bucket: &str) -> String {
    bucket.trim().to_string()
}

fn cancel_registry() -> &'static Mutex<CancelRegistry> {
    static REGISTRY: OnceLock<Mutex<CancelRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(CancelRegistry::default()))
}

pub fn current_endpoint_cancel_flag(endpoint: &str) -> Arc<AtomicBool> {
    let clean = normalize_endpoint(endpoint);
    if clean.is_empty() {
        return Arc::new(AtomicBool::new(false));
    }
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(existing) = guard.endpoint_flags.get(&clean) {
        if !existing.load(Ordering::Acquire) {
            return existing.clone();
        }
    }
    let fresh = Arc::new(AtomicBool::new(false));
    guard.endpoint_flags.insert(clean, fresh.clone());
    fresh
}

pub fn current_bucket_cancel_flag(endpoint: &str, bucket: &str) -> Arc<AtomicBool> {
    let clean_ep = normalize_endpoint(endpoint);
    if clean_ep.is_empty() {
        return Arc::new(AtomicBool::new(false));
    }
    let clean_bucket = normalize_bucket(bucket);
    if clean_bucket.is_empty() {
        return current_endpoint_cancel_flag(&clean_ep);
    }
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    let key = (clean_ep.clone(), clean_bucket);
    if let Some(existing) = guard.bucket_flags.get(&key) {
        if !existing.load(Ordering::Acquire) {
            return existing.clone();
        }
    }
    let fresh = Arc::new(AtomicBool::new(false));
    guard.bucket_flags.insert(key, fresh.clone());
    let children = guard.endpoint_children.entry(clean_ep).or_default();
    CancelRegistry::push_weak(children, &fresh);
    fresh
}

pub fn register_transfer_group_flag(
    endpoint: &str,
    bucket: &str,
    group_id: &str,
) -> Arc<AtomicBool> {
    let clean_gid = group_id.trim();
    if clean_gid.is_empty() {
        return current_bucket_cancel_flag(endpoint, bucket);
    }
    let clean_ep = normalize_endpoint(endpoint);
    let clean_bucket = normalize_bucket(bucket);
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    if guard
        .recently_cancelled_groups
        .iter()
        .any(|g| g == clean_gid)
    {
        return Arc::new(AtomicBool::new(true));
    }
    if let Some(existing) = guard.group_entries.get(clean_gid) {
        return existing.flag.clone();
    }
    let flag = Arc::new(AtomicBool::new(false));
    if !clean_ep.is_empty() {
        let ep_children = guard.endpoint_children.entry(clean_ep.clone()).or_default();
        CancelRegistry::push_weak(ep_children, &flag);
        if !clean_bucket.is_empty() {
            let b_children = guard
                .bucket_children
                .entry((clean_ep.clone(), clean_bucket.clone()))
                .or_default();
            CancelRegistry::push_weak(b_children, &flag);
        }
    }
    guard.group_entries.insert(
        clean_gid.to_string(),
        GroupCancelEntry {
            endpoint: clean_ep,
            bucket: clean_bucket,
            flag: flag.clone(),
        },
    );
    flag
}

pub fn cancel_transfer_group(group_id: &str) {
    let clean_gid = group_id.trim();
    if clean_gid.is_empty() {
        return;
    }
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    guard.record_cancelled_group(clean_gid);
    if let Some(entry) = guard.group_entries.remove(clean_gid) {
        entry.flag.store(true, Ordering::Release);
    }
}

pub fn release_transfer_group(group_id: &str) {
    let clean_gid = group_id.trim();
    if clean_gid.is_empty() {
        return;
    }
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    guard.group_entries.remove(clean_gid);
}

pub fn cancel_bucket_transfers(endpoint: &str, bucket: &str) -> Arc<AtomicBool> {
    let clean_ep = normalize_endpoint(endpoint);
    let clean_bucket = normalize_bucket(bucket);
    let fresh = Arc::new(AtomicBool::new(false));
    if clean_ep.is_empty() || clean_bucket.is_empty() {
        return fresh;
    }
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    let key = (clean_ep.clone(), clean_bucket.clone());
    if let Some(prev) = guard.bucket_flags.insert(key.clone(), fresh.clone()) {
        prev.store(true, Ordering::Release);
    }
    let ep_children = guard.endpoint_children.entry(clean_ep.clone()).or_default();
    CancelRegistry::push_weak(ep_children, &fresh);

    if let Some(children) = guard.bucket_children.remove(&key) {
        for weak in children {
            if let Some(arc) = weak.upgrade() {
                arc.store(true, Ordering::Release);
            }
        }
    }
    let matching_groups: Vec<String> = guard
        .group_entries
        .iter()
        .filter(|(_, entry)| entry.endpoint == clean_ep && entry.bucket == clean_bucket)
        .map(|(gid, _)| gid.clone())
        .collect();
    for gid in matching_groups {
        if let Some(entry) = guard.group_entries.remove(&gid) {
            entry.flag.store(true, Ordering::Release);
        }
        guard.record_cancelled_group(&gid);
    }
    fresh
}

pub fn cancel_endpoint_transfers(endpoint: &str) -> Arc<AtomicBool> {
    let clean_ep = normalize_endpoint(endpoint);
    let fresh = Arc::new(AtomicBool::new(false));
    if clean_ep.is_empty() {
        return fresh;
    }
    let mut guard = cancel_registry().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(prev) = guard.endpoint_flags.insert(clean_ep.clone(), fresh.clone()) {
        prev.store(true, Ordering::Release);
    }
    let bucket_keys: Vec<(String, String)> = guard
        .bucket_flags
        .keys()
        .filter(|(ep, _)| ep == &clean_ep)
        .cloned()
        .collect();
    for key in bucket_keys {
        if let Some(prev) = guard.bucket_flags.remove(&key) {
            prev.store(true, Ordering::Release);
        }
    }
    let bucket_child_keys: Vec<(String, String)> = guard
        .bucket_children
        .keys()
        .filter(|(ep, _)| ep == &clean_ep)
        .cloned()
        .collect();
    for key in bucket_child_keys {
        if let Some(children) = guard.bucket_children.remove(&key) {
            for weak in children {
                if let Some(arc) = weak.upgrade() {
                    arc.store(true, Ordering::Release);
                }
            }
        }
    }
    if let Some(children) = guard.endpoint_children.remove(&clean_ep) {
        for weak in children {
            if let Some(arc) = weak.upgrade() {
                arc.store(true, Ordering::Release);
            }
        }
    }
    let matching_groups: Vec<String> = guard
        .group_entries
        .iter()
        .filter(|(_, entry)| entry.endpoint == clean_ep)
        .map(|(gid, _)| gid.clone())
        .collect();
    for gid in matching_groups {
        if let Some(entry) = guard.group_entries.remove(&gid) {
            entry.flag.store(true, Ordering::Release);
        }
        guard.record_cancelled_group(&gid);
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
            for idx in 0..workers {
                let spawn_res = std::thread::Builder::new()
                    .name(format!("s3nomi-cancel-worker-{idx}"))
                    .stack_size(crate::oob_read::client_pool::NATIVE_WORKER_STACK_BYTES)
                    .spawn_scoped(scope, move || loop {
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
                if let Err(e) = spawn_res {
                    abort_ref.store(true, Ordering::Release);
                    let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.is_none() {
                        *guard = Some(S3nomiError::internal(format!(
                            "Failed to spawn cancellable work-queue thread: {e}"
                        )));
                    }
                    break;
                }
            }
        });

        if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod work_queue_stack_tests {
    use super::run_cancellable_work_queue;
    use crate::errors::S3nomiErrorCode;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[inline(never)]
    fn probe_four_mib_stack_frame(seed: u8) -> u8 {
        let mut frame = [0u8; 4 * 1024 * 1024];
        frame[0] = std::hint::black_box(seed);
        frame[frame.len() / 2] = std::hint::black_box(seed.rotate_left(3));
        frame[frame.len() - 1] = std::hint::black_box(!seed);
        let probe_ref = std::hint::black_box(&frame);
        std::hint::black_box(
            probe_ref[0] ^ probe_ref[probe_ref.len() / 2] ^ probe_ref[probe_ref.len() - 1],
        )
    }

    #[test]
    fn cancellable_work_queue_executes_four_mib_stack_frame_without_overflow() {
        let items = [0x11u8, 0x22u8];
        let cancel = AtomicBool::new(false);
        let processed = AtomicUsize::new(0);
        let res = run_cancellable_work_queue(&items, 2, &cancel, |&seed| {
            let expected = seed ^ seed.rotate_left(3) ^ !seed;
            assert_eq!(probe_four_mib_stack_frame(seed), expected);
            processed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        assert!(res.is_ok());
        assert_eq!(processed.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn cancellable_work_queue_stops_when_cancellation_flag_is_set() {
        let items = [1u8, 2u8, 3u8];
        let cancel = AtomicBool::new(true);
        let processed = AtomicUsize::new(0);
        let err = run_cancellable_work_queue(&items, 2, &cancel, |_| {
            processed.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .expect_err("cancelled queue must return Err");
        assert_eq!(err.code, S3nomiErrorCode::Cancelled);
        assert_eq!(processed.load(Ordering::Relaxed), 0);
    }
}
