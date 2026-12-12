//! The WebAssembly boundary.
//!
//! The page reaches [`Session::call`] through four exported functions and one import, with no
//! generated bindings. It copies an operation name, a JSON document and a blob into memory
//! from [`upki_alloc`], calls [`upki_call`], and reads back a JSON response: `{"ok": ...}` or
//! `{"error": "..."}`.
//!
//! WebAssembly here is single-threaded, and the page reads each response before it makes
//! another call, which is what keeps the pointer from [`upki_response`] good for as long as
//! the page uses it.

use core::cell::RefCell;
use core::{ptr, slice, str};
use std::panic;
use std::sync::Once;

use crate::Session;

thread_local! {
    static SESSION: RefCell<Session> = RefCell::new(Session::new());
    static RESPONSE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// Shows a diagnostic to whoever is debugging the page.
    fn upki_log(ptr: *const u8, len: usize);
}

/// Reserves `len` bytes for the page to write an argument into. The page hands the buffer
/// back to [`upki_free`] with the same `len`.
#[unsafe(no_mangle)]
pub extern "C" fn upki_alloc(len: usize) -> *mut u8 {
    // A boxed slice, because its allocation is exactly `len` bytes: a `Vec` promises only
    // that it has room for at least that many.
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// Releases a buffer obtained from [`upki_alloc`].
///
/// # Safety
///
/// `ptr` must have come from `upki_alloc(len)` and must not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_free(ptr: *mut u8, len: usize) {
    // SAFETY: the caller returns exactly the allocation `upki_alloc` leaked.
    drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len)) });
}

/// Runs one operation and returns the length of its JSON response, which stays readable at
/// [`upki_response`] until the next call.
///
/// # Safety
///
/// Each pointer must address as many initialized bytes as its length says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_call(
    op: *const u8,
    op_len: usize,
    params: *const u8,
    params_len: usize,
    blob: *const u8,
    blob_len: usize,
) -> usize {
    install_panic_hook();

    // SAFETY: the caller vouches for each pointer and length.
    let (op, params, blob) = unsafe {
        (
            bytes(op, op_len),
            bytes(params, params_len),
            bytes(blob, blob_len),
        )
    };
    let result = match (str::from_utf8(op), str::from_utf8(params)) {
        (Ok(op), Ok(params)) => SESSION
            .with_borrow_mut(|session| session.call(op, params, blob).map_err(|e| e.to_string())),
        _ => Err("the operation name and parameters must be UTF-8".to_string()),
    };

    let response = match result {
        Ok(json) => format!(r#"{{"ok":{json}}}"#),
        Err(message) => serde_json::json!({"error": message}).to_string(),
    };
    RESPONSE.with_borrow_mut(|slot| {
        *slot = response.into_bytes();
        slot.len()
    })
}

/// Where the most recent response from [`upki_call`] begins.
#[unsafe(no_mangle)]
pub extern "C" fn upki_response() -> *const u8 {
    RESPONSE.with_borrow(|slot| slot.as_ptr())
}

/// # Safety
///
/// `ptr` must address `len` initialized bytes that outlive the returned slice, unless `len`
/// is zero.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    match len {
        // The page passes a null pointer for an absent argument.
        0 => &[],
        // SAFETY: the caller vouches for `ptr` and `len`.
        _ => unsafe { slice::from_raw_parts(ptr, len) },
    }
}

/// Hands a panic's message to the page before the module traps. All the page sees otherwise
/// is an opaque `RuntimeError`.
fn install_panic_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        panic::set_hook(Box::new(|info| {
            let message = info.to_string();
            // SAFETY: the pointer and length describe `message`, which outlives the call.
            unsafe { upki_log(message.as_ptr(), message.len()) };
        }));
    });
}

// This module only verifies signatures. Fail closed if a future operation requests randomness.
getrandom::register_custom_getrandom!(no_randomness);
fn no_randomness(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
