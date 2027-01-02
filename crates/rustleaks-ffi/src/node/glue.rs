//! Registration, the native functions and the work callbacks of the Node
//! addon. The TypeScript code is their only caller; the `Addon` interface
//! in `bindings/node/src/loader.ts` lists them.
//!
//! Rules that the code below keeps:
//!
//! - Node-API functions are called only through [`Env`], which exists only
//!   during a callback that Node made on the thread of that environment.
//! - Every callback body runs inside `catch_unwind`.
//! - The native layer creates no `Error` objects. A failure throws or
//!   rejects with a plain object `{ status, message }`, and the TypeScript
//!   code builds the errors that users see.
//! - The part of a job that runs on a pool thread is a [`Task`], which must
//!   be `Send`, so it holds no Node handle. Engine builds and scans run on
//!   the pool thread itself, which has an 8 MiB stack.
//! - No static object has a destructor and nothing registers an exit
//!   handler, so an exit with scans in flight has nothing to tear down.
//! - Node calls each native function, such as `engine_new` or `scan`, with
//!   the `env` and `info` of a call of that function, on the thread of that
//!   environment. That is the safety contract of each of them. Only the
//!   callbacks with another contract, such as `finalize`, `execute` and
//!   `complete`, have a `# Safety` section.

use std::cell::RefCell;
use std::ffi::{c_char, c_void};
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rustleaks_core::config::BUILTIN_RULES_SHA256;

use super::options::{self, DETECTION_SLOTS, ENGINE_SLOTS};
use super::pack;
use super::sys::{
    self, NAPI_CANCELLED, NAPI_ENUMERABLE, NAPI_EXTERNAL, NAPI_FLOAT64_ARRAY, NAPI_NUMBER,
    NAPI_OBJECT, NAPI_OK, NAPI_STRING, NAPI_UINT8_ARRAY, NAPI_UNDEFINED, napi_callback,
    napi_callback_info, napi_deferred, napi_env, napi_property_descriptor, napi_status,
    napi_type_tag, napi_value, napi_valuetype,
};
use crate::abi::{ERROR_CLOSED, ERROR_ENGINE, ERROR_INVALID_ARGUMENT, UNLIMITED};
use crate::cancel::CancelHandle;
use crate::handles::{
    EngineHandle, FfiError, Options, PreparedScan, check_input_size, check_path_len,
};

/// The Node-API version that the addon declares.
const NAPI_VERSION: i32 = 8;

/// The version of this native contract: the functions and their arguments.
/// The result buffer has its own version, [`pack::FORMAT_VERSION`]. The
/// TypeScript code refuses an addon with another value of either.
const NATIVE_ABI: u32 = 3;

/// The library version, the same as the `rustleaks-core` version.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whether the image is pinned already.
static PINNED: AtomicBool = AtomicBool::new(false);

/// A failure that a native function throws or a Promise rejects with.
#[derive(Debug)]
struct Failure {
    status: i32,
    message: String,
}

impl Failure {
    fn new(status: i32, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(ERROR_INVALID_ARGUMENT, message)
    }

    fn panic() -> Self {
        Self::from(FfiError::panic())
    }

    /// A Node-API call that failed.
    fn napi(call: &str, status: napi_status) -> Self {
        Self::new(
            ERROR_ENGINE,
            format!("Node-API call {call} failed with status {status}"),
        )
    }
}

impl From<FfiError> for Failure {
    fn from(error: FfiError) -> Self {
        Self::new(error.kind(), error.message())
    }
}

type Outcome<T> = Result<T, Failure>;

/// The environment of a callback that Node made. It is not `Send`, and its
/// lifetime keeps it inside the callback, so every call through it happens
/// on the thread Node called on, while the callback's values are alive.
#[derive(Clone, Copy)]
struct Env<'a> {
    raw: napi_env,
    callback: PhantomData<&'a ()>,
}

/// Checks the status of a Node-API call.
fn check(call: &str, status: napi_status) -> Outcome<()> {
    if status == NAPI_OK {
        Ok(())
    } else {
        Err(Failure::napi(call, status))
    }
}

impl<'a> Env<'a> {
    /// # Safety
    ///
    /// `raw` is the environment that Node passed to the running callback,
    /// and the `Env` does not outlive that callback.
    const unsafe fn new(raw: napi_env) -> Self {
        Self {
            raw,
            callback: PhantomData,
        }
    }

    #[expect(clippy::similar_names, reason = "argc and argv are the Node-API names")]
    fn args<const N: usize>(self, info: napi_callback_info) -> Outcome<[napi_value; N]> {
        let mut argv = [ptr::null_mut(); N];
        let mut argc = N;
        // SAFETY: `info` is the callback info of this callback, and `argv`
        // has room for `argc` values. Node fills missing arguments with
        // `undefined`.
        let status = unsafe {
            sys::napi_get_cb_info(
                self.raw,
                info,
                &raw mut argc,
                argv.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        check("napi_get_cb_info", status)?;
        Ok(argv)
    }

    fn type_of(self, value: napi_value) -> Outcome<napi_valuetype> {
        let mut kind = 0;
        // SAFETY: `value` is a value of this callback.
        let status = unsafe { sys::napi_typeof(self.raw, value, &raw mut kind) };
        check("napi_typeof", status)?;
        Ok(kind)
    }

    fn is_undefined(self, value: napi_value) -> Outcome<bool> {
        Ok(self.type_of(value)? == NAPI_UNDEFINED)
    }

    fn number(self, value: napi_value) -> Outcome<f64> {
        let mut number = 0.0;
        // SAFETY: `value` is a value of this callback.
        let status = unsafe { sys::napi_get_value_double(self.raw, value, &raw mut number) };
        check("napi_get_value_double", status)?;
        Ok(number)
    }

    /// The UTF-8 length of a string, without copying it.
    fn utf8_len(self, value: napi_value) -> Outcome<usize> {
        let mut len = 0;
        // SAFETY: a null buffer asks only for the length.
        let status = unsafe {
            sys::napi_get_value_string_utf8(self.raw, value, ptr::null_mut(), 0, &raw mut len)
        };
        check("napi_get_value_string_utf8", status)?;
        Ok(len)
    }

    /// The UTF-8 bytes of a string of `len` bytes, copied into a new
    /// `Vec`. Node replaces lone surrogates; the TypeScript code rejects
    /// them first.
    fn utf8(self, value: napi_value, len: usize) -> Outcome<Vec<u8>> {
        // Node writes a NUL after the bytes.
        let capacity = len
            .checked_add(1)
            .ok_or_else(|| Failure::invalid("the string is too long"))?;
        let mut bytes = allocate(capacity)?;
        let mut written = 0;
        // SAFETY: `bytes` has room for `capacity` bytes, and Node writes at
        // most that many, then reports how many it wrote before the NUL.
        let status = unsafe {
            sys::napi_get_value_string_utf8(
                self.raw,
                value,
                bytes.as_mut_ptr().cast::<c_char>(),
                capacity,
                &raw mut written,
            )
        };
        check("napi_get_value_string_utf8", status)?;
        if written > len {
            return Err(Failure::new(
                ERROR_ENGINE,
                "Node wrote more than it measured",
            ));
        }
        // SAFETY: Node initialized the first `written` bytes.
        unsafe { bytes.set_len(written) };
        #[cfg(feature = "node-test-hooks")]
        hooks::copied(written);
        Ok(bytes)
    }

    /// A string argument as UTF-8 bytes.
    fn string(self, value: napi_value, what: &str) -> Outcome<Vec<u8>> {
        if self.type_of(value)? != NAPI_STRING {
            return Err(Failure::invalid(format!("{what} must be a string")));
        }
        let len = self.utf8_len(value)?;
        self.utf8(value, len)
    }

    /// The bytes of a typed array on an `ArrayBuffer` that is not
    /// detached, copied into a new `Vec`. `accept` sees the element type
    /// and the length in bytes first, so that a view of the wrong type or
    /// length fails before anything is copied. The copy is made in this
    /// call, and no JavaScript runs during it.
    fn typed_array(
        self,
        value: napi_value,
        what: &str,
        accept: impl FnOnce(i32, usize) -> Outcome<()>,
    ) -> Outcome<Vec<u8>> {
        let mut kind = 0;
        let mut length = 0;
        let mut data = ptr::null_mut();
        let mut buffer = ptr::null_mut();
        let mut offset = 0;
        // SAFETY: every out pointer is valid for one write. A value that is
        // not a typed array gives `napi_invalid_arg`.
        let status = unsafe {
            sys::napi_get_typedarray_info(
                self.raw,
                value,
                &raw mut kind,
                &raw mut length,
                &raw mut data,
                &raw mut buffer,
                &raw mut offset,
            )
        };
        if status != NAPI_OK {
            return Err(Failure::invalid(format!("{what} must be a typed array")));
        }
        let mut is_array_buffer = false;
        // SAFETY: `buffer` is the buffer value that Node returned above.
        let status =
            unsafe { sys::napi_is_arraybuffer(self.raw, buffer, &raw mut is_array_buffer) };
        check("napi_is_arraybuffer", status)?;
        if !is_array_buffer {
            return Err(Failure::invalid(format!(
                "{what} must not be on a SharedArrayBuffer"
            )));
        }
        let mut detached = false;
        // SAFETY: `buffer` is an ArrayBuffer value of this callback.
        let status =
            unsafe { sys::napi_is_detached_arraybuffer(self.raw, buffer, &raw mut detached) };
        check("napi_is_detached_arraybuffer", status)?;
        if detached {
            return Err(Failure::invalid(format!("{what} is on a detached buffer")));
        }
        let width = match kind {
            NAPI_UINT8_ARRAY => 1,
            NAPI_FLOAT64_ARRAY => 8,
            _ => {
                return Err(Failure::invalid(format!(
                    "{what} has the wrong element type"
                )));
            }
        };
        let len = length
            .checked_mul(width)
            .ok_or_else(|| Failure::invalid(format!("{what} is too long")))?;
        accept(kind, len)?;
        let mut bytes = allocate(len)?;
        if len > 0 {
            // SAFETY: Node reports that `data` points to the `length`
            // elements of the view, `len` bytes, inside a live ArrayBuffer
            // that is not shared, so no other thread writes them, and no
            // JavaScript runs during this copy. `bytes` has room for `len`.
            unsafe {
                ptr::copy_nonoverlapping(data.cast::<u8>(), bytes.as_mut_ptr(), len);
                bytes.set_len(len);
            }
        }
        #[cfg(feature = "node-test-hooks")]
        hooks::copied(len);
        Ok(bytes)
    }

    fn bytes(self, value: napi_value, what: &str) -> Outcome<Vec<u8>> {
        self.bytes_within(value, what, |_| Ok(()))
    }

    /// The bytes of a `Uint8Array`, after `check` accepts their length.
    fn bytes_within(
        self,
        value: napi_value,
        what: &str,
        check: impl FnOnce(usize) -> Outcome<()>,
    ) -> Outcome<Vec<u8>> {
        self.typed_array(value, what, |kind, len| {
            if kind != NAPI_UINT8_ARRAY {
                return Err(Failure::invalid(format!("{what} must be a Uint8Array")));
            }
            check(len)
        })
    }

    fn slots(self, value: napi_value, what: &str, count: usize) -> Outcome<Vec<f64>> {
        let bytes = self.typed_array(value, what, |kind, len| {
            if kind != NAPI_FLOAT64_ARRAY || len != count * 8 {
                return Err(Failure::invalid(format!(
                    "{what} must be a Float64Array of {count} slots"
                )));
            }
            Ok(())
        })?;
        Ok(bytes
            .chunks_exact(8)
            .map(|chunk| f64::from_ne_bytes(chunk.try_into().unwrap_or_default()))
            .collect())
    }

    fn array(self, value: napi_value, what: &str) -> Outcome<Vec<napi_value>> {
        let mut is_array = false;
        // SAFETY: `value` is a value of this callback.
        let status = unsafe { sys::napi_is_array(self.raw, value, &raw mut is_array) };
        check("napi_is_array", status)?;
        if !is_array {
            return Err(Failure::invalid(format!("{what} must be an array")));
        }
        let mut len = 0;
        // SAFETY: `value` is an array.
        let status = unsafe { sys::napi_get_array_length(self.raw, value, &raw mut len) };
        check("napi_get_array_length", status)?;
        (0..len)
            .map(|index| {
                let mut element = ptr::null_mut();
                // SAFETY: `value` is an array; the TypeScript code passes a
                // plain array that it made, so no getter runs.
                let status =
                    unsafe { sys::napi_get_element(self.raw, value, index, &raw mut element) };
                check("napi_get_element", status)?;
                Ok(element)
            })
            .collect()
    }

    fn undefined(self) -> Outcome<napi_value> {
        let mut value = ptr::null_mut();
        // SAFETY: the out pointer is valid for one write.
        let status = unsafe { sys::napi_get_undefined(self.raw, &raw mut value) };
        check("napi_get_undefined", status)?;
        Ok(value)
    }

    fn double(self, number: f64) -> Outcome<napi_value> {
        let mut value = ptr::null_mut();
        // SAFETY: the out pointer is valid for one write.
        let status = unsafe { sys::napi_create_double(self.raw, number, &raw mut value) };
        check("napi_create_double", status)?;
        Ok(value)
    }

    fn limit(self, limit: u64) -> Outcome<napi_value> {
        #[expect(clippy::cast_precision_loss, reason = "limits are below 2^53")]
        let number = if limit == UNLIMITED {
            f64::INFINITY
        } else {
            limit as f64
        };
        self.double(number)
    }

    fn text(self, text: &str) -> Outcome<napi_value> {
        let mut value = ptr::null_mut();
        // SAFETY: `text` is valid UTF-8 of the given length.
        let status = unsafe {
            sys::napi_create_string_utf8(self.raw, text.as_ptr().cast(), text.len(), &raw mut value)
        };
        check("napi_create_string_utf8", status)?;
        Ok(value)
    }

    fn object(self) -> Outcome<napi_value> {
        let mut value = ptr::null_mut();
        // SAFETY: the out pointer is valid for one write.
        let status = unsafe { sys::napi_create_object(self.raw, &raw mut value) };
        check("napi_create_object", status)?;
        Ok(value)
    }

    /// Sets a property. `name` ends with a NUL.
    fn set(self, object: napi_value, name: &str, value: napi_value) -> Outcome<()> {
        debug_assert!(name.ends_with('\0'));
        // SAFETY: `object` is an object of this callback and `name` is a
        // NUL-terminated string.
        let status =
            unsafe { sys::napi_set_named_property(self.raw, object, name.as_ptr().cast(), value) };
        check("napi_set_named_property", status)
    }

    fn strings<'s>(self, values: impl ExactSizeIterator<Item = &'s str>) -> Outcome<napi_value> {
        let mut array = ptr::null_mut();
        // SAFETY: the out pointer is valid for one write.
        let status =
            unsafe { sys::napi_create_array_with_length(self.raw, values.len(), &raw mut array) };
        check("napi_create_array_with_length", status)?;
        for (index, text) in values.enumerate() {
            let index = u32::try_from(index).map_err(|_| Failure::invalid("too many strings"))?;
            let element = self.text(text)?;
            // SAFETY: `array` is an array of this callback.
            let status = unsafe { sys::napi_set_element(self.raw, array, index, element) };
            check("napi_set_element", status)?;
        }
        Ok(array)
    }

    /// A new `ArrayBuffer` with a copy of `bytes`.
    fn array_buffer(self, bytes: &[u8]) -> Outcome<napi_value> {
        let mut data = ptr::null_mut();
        let mut value = ptr::null_mut();
        // SAFETY: both out pointers are valid for one write.
        let status = unsafe {
            sys::napi_create_arraybuffer(self.raw, bytes.len(), &raw mut data, &raw mut value)
        };
        check("napi_create_arraybuffer", status)?;
        if !bytes.is_empty() {
            // SAFETY: Node returned `data` as the start of a new buffer of
            // `bytes.len()` bytes that nothing else uses yet.
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), data.cast::<u8>(), bytes.len()) };
        }
        Ok(value)
    }

    /// The plain object `{ status, message }` of a failure.
    fn failure(self, failure: &Failure) -> Outcome<napi_value> {
        let object = self.object()?;
        self.set(object, "status\0", self.double(f64::from(failure.status))?)?;
        self.set(object, "message\0", self.text(&failure.message)?)?;
        Ok(object)
    }

    /// Clears an exception that a failed call left pending.
    fn clear_exception(self) {
        let mut pending = false;
        // SAFETY: the out pointer is valid for one write.
        let status = unsafe { sys::napi_is_exception_pending(self.raw, &raw mut pending) };
        if status == NAPI_OK && pending {
            let mut exception = ptr::null_mut();
            // SAFETY: the out pointer is valid for one write.
            let _ = unsafe { sys::napi_get_and_clear_last_exception(self.raw, &raw mut exception) };
        }
    }

    /// Throws the plain object of a failure. If even that fails, nothing
    /// is thrown and the function returns `undefined`.
    fn throw(self, failure: &Failure) {
        self.clear_exception();
        if let Ok(object) = self.failure(failure) {
            // SAFETY: `object` is a value of this callback.
            let _ = unsafe { sys::napi_throw(self.raw, object) };
        }
    }

    fn promise(self) -> Outcome<(Deferred, napi_value)> {
        let mut deferred = ptr::null_mut();
        let mut promise = ptr::null_mut();
        // SAFETY: both out pointers are valid for one write.
        let status =
            unsafe { sys::napi_create_promise(self.raw, &raw mut deferred, &raw mut promise) };
        check("napi_create_promise", status)?;
        Ok((Deferred(deferred), promise))
    }

    /// Settles a Promise. Node frees the deferred. When the environment is
    /// closing, the call can fail; the failure and any pending exception
    /// are ignored.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the deferred by value lets it settle only once"
    )]
    fn settle(self, deferred: Deferred, outcome: Outcome<napi_value>) {
        let _ = match outcome {
            // SAFETY: `deferred` came from `napi_create_promise` in this
            // environment and was not settled before; it is consumed here.
            Ok(value) => unsafe { sys::napi_resolve_deferred(self.raw, deferred.0, value) },
            Err(failure) => {
                if let Ok(object) = self.failure(&failure) {
                    // SAFETY: as above.
                    unsafe { sys::napi_reject_deferred(self.raw, deferred.0, object) }
                } else {
                    self.clear_exception();
                    match self.undefined() {
                        // SAFETY: as above. A rejection with `undefined` is
                        // the TypeScript code's sign of a lost failure.
                        Ok(value) => unsafe {
                            sys::napi_reject_deferred(self.raw, deferred.0, value)
                        },
                        Err(_) => NAPI_OK,
                    }
                }
            }
        };
        self.clear_exception();
    }

    /// A new external value that owns `value`, tagged with the tag of `T`.
    /// Its finalizer drops `value`. It is the only place that tags a value.
    fn external<T: Handle>(self, value: T) -> Outcome<napi_value> {
        let data = Box::into_raw(Box::new(value));
        let mut external = ptr::null_mut();
        // SAFETY: `data` is a box that the finalizer takes back exactly once.
        let status = unsafe {
            sys::napi_create_external(
                self.raw,
                data.cast(),
                Some(finalize::<T>),
                ptr::null_mut(),
                &raw mut external,
            )
        };
        if status != NAPI_OK {
            // SAFETY: Node did not take the box, so it is still ours.
            drop(unsafe { Box::from_raw(data) });
            return Err(Failure::napi("napi_create_external", status));
        }
        let tag = tag::<T>();
        // SAFETY: `external` is a new value without a tag. `tag` is valid for
        // this call; Node copies it.
        let status = unsafe { sys::napi_type_tag_object(self.raw, external, &raw const tag) };
        check("napi_type_tag_object", status)?;
        Ok(external)
    }

    /// The `T` that a handle argument owns. A value that is not a handle of
    /// `T` from this image of the addon is rejected before use.
    fn handle<T: Handle>(self, value: napi_value) -> Outcome<&'a T> {
        let wrong =
            || Failure::invalid(format!("{} is not a rustleaks {} handle", T::NAME, T::NAME));
        if self.type_of(value)? != NAPI_EXTERNAL {
            return Err(wrong());
        }
        let tag = tag::<T>();
        let mut tagged = false;
        // SAFETY: `value` is an external of this callback, and `tag` is
        // valid for this call. Node only reads it during the check.
        let status = unsafe {
            sys::napi_check_object_type_tag(self.raw, value, &raw const tag, &raw mut tagged)
        };
        check("napi_check_object_type_tag", status)?;
        if !tagged {
            return Err(wrong());
        }
        let mut data = ptr::null_mut();
        // SAFETY: `value` is an external.
        let status = unsafe { sys::napi_get_value_external(self.raw, value, &raw mut data) };
        check("napi_get_value_external", status)?;
        let data = data.cast::<T>();
        if data.is_null() {
            return Err(wrong());
        }
        // SAFETY: the value has the tag of `T`. Only `external::<T>` gives a
        // value that tag in this image: `external` is the only place that
        // tags a value, and the tags of two handle types of one image differ
        // in `Handle::KIND`. A value from another image of the addon has a
        // tag that hashes that image's address instead. So `data` is the box
        // of a `T` that `external::<T>` made. The value is an argument of
        // this callback, so it is alive and its finalizer has not run, and
        // the reference does not outlive the callback.
        Ok(unsafe { &*data })
    }
}

/// Allocates room for `len` bytes, or fails without aborting.
fn allocate(len: usize) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| Failure::new(ERROR_ENGINE, format!("cannot allocate {len} bytes")))?;
    Ok(bytes)
}

/// The finalizer of an external made by [`Env::external`].
///
/// # Safety
///
/// Node calls it once, with the data of an external that `Env::external`
/// made for a `T`, after the external is gone.
unsafe extern "C" fn finalize<T>(_env: napi_env, data: *mut c_void, _hint: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `data` is the box that `Env::external` gave Node, and
        // Node calls the finalizer once, after the value is gone.
        drop(unsafe { Box::from_raw(data.cast::<T>()) });
    }));
}

/// The resolver of a Promise, not yet settled.
struct Deferred(napi_deferred);

/// A byte whose address differs between loaded images of the addon.
static IMAGE: u8 = 0;

/// The type tag of the handles of `T`: a hash of the version, the native
/// contract and the address of [`IMAGE`], with `T::KIND` in the high half.
/// A handle of another build of the addon, such as the test addon, or of
/// another copy of the same file is rejected, since its boxes may have
/// another layout and belong to another image. The tags of two handle types
/// of one image differ exactly, because their kinds differ.
fn tag<T: Handle>() -> napi_type_tag {
    fn fnv(seed: u64, parts: &[&[u8]]) -> u64 {
        let mut hash = seed;
        for byte in parts.iter().flat_map(|part| part.iter()) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }
    let abi = NATIVE_ABI.to_le_bytes();
    let image = (&raw const IMAGE).addr().to_le_bytes();
    let parts: [&[u8]; 4] = [b"rustleaks-node", VERSION.as_bytes(), &abi, &image];
    napi_type_tag {
        lower: fnv(0xcbf2_9ce4_8422_2325, &parts),
        upper: fnv(0x6c62_272e_07bb_0142, &parts) ^ T::KIND,
    }
}

/// A type that a handle owns.
trait Handle: 'static {
    /// The number that [`tag`] puts in the tag of the handles of this type.
    /// No two handle types have the same one.
    const KIND: u64;
    /// The handle name, for messages.
    const NAME: &'static str;
}

impl Handle for EngineSlot {
    const KIND: u64 = 1;
    const NAME: &'static str = "engine";
}

impl Handle for InputSlot {
    const KIND: u64 = 2;
    const NAME: &'static str = "input";
}

impl Handle for CancelHandle {
    const KIND: u64 = 3;
    const NAME: &'static str = "cancel";
}

const _: () = assert!(
    EngineSlot::KIND != InputSlot::KIND
        && EngineSlot::KIND != CancelHandle::KIND
        && InputSlot::KIND != CancelHandle::KIND,
    "two handle types have the same kind"
);

/// The object behind an engine handle. It lives on the JavaScript thread;
/// scans hold their own reference to the engine.
struct EngineSlot {
    engine: RefCell<Option<Arc<EngineHandle>>>,
    max_input_bytes: u64,
    max_result_bytes: u64,
}

impl EngineSlot {
    fn engine(&self) -> Outcome<Arc<EngineHandle>> {
        self.engine
            .borrow()
            .clone()
            .ok_or_else(|| Failure::new(ERROR_CLOSED, "the engine is closed"))
    }
}

/// The object behind an input handle: one copy of a byte input, until a
/// scan takes it or `inputFree` drops it.
struct InputSlot(RefCell<Option<Vec<u8>>>);

/// Work on a pool thread and its result.
trait Task: Send + 'static {
    /// Runs on a pool thread, inside `catch_unwind`. It calls no Node
    /// function.
    fn execute(&mut self);

    /// Runs on the pool thread when `execute` panicked.
    fn panicked(&mut self);

    /// Runs on the JavaScript thread: the value that resolves the Promise,
    /// or the failure that rejects it.
    fn finish(self, env: Env<'_>) -> Outcome<napi_value>;
}

/// One queued job. Node passes its address to both callbacks. Only the
/// `task` field is touched on the pool thread.
struct Job<T> {
    deferred: Deferred,
    work: sys::napi_async_work,
    task: T,
}

/// Queues `task` on Node's thread pool, to settle `deferred` when it ends.
///
/// # Errors
///
/// Gives `deferred` back with the failure when the work cannot be queued.
fn queue<T: Task>(env: Env<'_>, deferred: Deferred, task: T) -> Result<(), (Deferred, Failure)> {
    let name = match env.text("rustleaks") {
        Ok(name) => name,
        Err(failure) => return Err((deferred, failure)),
    };
    let job = Box::into_raw(Box::new(Job {
        deferred,
        work: ptr::null_mut(),
        task,
    }));
    let mut work = ptr::null_mut();
    // SAFETY: the callbacks match the job's type, and `job` stays valid
    // until `complete` takes it back.
    let status = unsafe {
        sys::napi_create_async_work(
            env.raw,
            ptr::null_mut(),
            name,
            Some(execute::<T>),
            Some(complete::<T>),
            job.cast(),
            &raw mut work,
        )
    };
    if status != NAPI_OK {
        // SAFETY: Node did not take the job, so it is still ours.
        let job = unsafe { Box::from_raw(job) };
        return Err((
            job.deferred,
            Failure::napi("napi_create_async_work", status),
        ));
    }
    // SAFETY: the work is not queued yet, so nothing else reads the job.
    unsafe { (*job).work = work };
    // SAFETY: `work` is the work made above.
    let status = unsafe { sys::napi_queue_async_work(env.raw, work) };
    if status != NAPI_OK {
        // SAFETY: the work was never queued, so Node calls neither
        // callback and the job is still ours.
        let _ = unsafe { sys::napi_delete_async_work(env.raw, work) };
        // SAFETY: as above.
        let job = unsafe { Box::from_raw(job) };
        return Err((job.deferred, Failure::napi("napi_queue_async_work", status)));
    }
    Ok(())
}

/// Runs a task on the pool thread. Only this function touches the task
/// there, and `T: Send` proves that it holds no Node handle.
fn run_on_pool<T: Task>(task: &mut T) {
    if catch_unwind(AssertUnwindSafe(|| task.execute())).is_err() {
        let _ = catch_unwind(AssertUnwindSafe(|| task.panicked()));
    }
}

/// The execute callback, on a pool thread.
///
/// # Safety
///
/// Node calls it once, on a pool thread, with the job that `queue` made
/// for this `T`.
unsafe extern "C" fn execute<T: Task>(_env: napi_env, data: *mut c_void) {
    // SAFETY: `data` is the job that `queue` made for this callback type.
    // Between queueing and `complete` the JavaScript thread does not touch
    // the job, and Node runs this callback once, so this is the only
    // reference to the task. No other field of the job is touched here.
    let task = unsafe { &mut (*data.cast::<Job<T>>()).task };
    run_on_pool(task);
}

/// The complete callback, on the JavaScript thread. It settles the Promise
/// and deletes the work, once. When the environment is closing, Node calls
/// can fail; the job is freed all the same.
///
/// # Safety
///
/// Node calls it once, on the thread of `env`, with the job that `queue`
/// made for this `T`, after `execute` returned or when the work was
/// cancelled.
unsafe extern "C" fn complete<T: Task>(env: napi_env, status: napi_status, data: *mut c_void) {
    // SAFETY: `data` is the job that `queue` made. `execute` has returned,
    // or never ran when the work was cancelled, and Node calls this
    // callback once, so the job is ours again.
    let job = unsafe { Box::from_raw(data.cast::<Job<T>>()) };
    // SAFETY: Node passed `env` to this callback.
    let env = unsafe { Env::new(env) };
    let Job {
        deferred,
        work,
        task,
    } = *job;
    // The task is consumed or dropped inside `catch_unwind` on every path,
    // since its drop can free an engine.
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if status == NAPI_OK {
            #[cfg(feature = "node-test-hooks")]
            hooks::fire(hooks::SCAN_COMPLETE);
            task.finish(env)
        } else {
            drop(task);
            if status == NAPI_CANCELLED {
                Err(Failure::new(ERROR_ENGINE, "the work was cancelled"))
            } else {
                Err(Failure::napi("the async work", status))
            }
        }
    }))
    .unwrap_or_else(|_| Err(Failure::panic()));
    let _ = catch_unwind(AssertUnwindSafe(|| env.settle(deferred, outcome)));
    // SAFETY: `work` is this job's work, and its callbacks are done.
    let _ = unsafe { sys::napi_delete_async_work(env.raw, work) };
    env.clear_exception();
}

/// Builds an engine on the pool thread.
struct BuildTask {
    options: Options,
    max_result_bytes: u64,
    outcome: Option<Result<EngineHandle, FfiError>>,
}

impl Task for BuildTask {
    fn execute(&mut self) {
        #[cfg(feature = "node-test-hooks")]
        hooks::fire(hooks::BUILD_EXECUTE);
        self.outcome = Some(EngineHandle::build_on_current_thread(&self.options));
    }

    fn panicked(&mut self) {
        self.outcome = Some(Err(FfiError::panic()));
    }

    fn finish(self, env: Env<'_>) -> Outcome<napi_value> {
        let engine = self.outcome.unwrap_or_else(|| Err(FfiError::panic()))?;
        let slot = EngineSlot {
            max_input_bytes: engine.max_input_bytes(),
            max_result_bytes: self.max_result_bytes,
            engine: RefCell::new(Some(Arc::new(engine))),
        };
        env.external(slot)
    }
}

/// Runs one scan on the pool thread and packs its result.
struct ScanTask {
    scan: Option<PreparedScan>,
    max_result_bytes: u64,
    outcome: Option<Result<Vec<u8>, FfiError>>,
}

impl Task for ScanTask {
    fn execute(&mut self) {
        #[cfg(feature = "node-test-hooks")]
        hooks::fire(hooks::SCAN_EXECUTE);
        #[cfg(feature = "node-test-hooks")]
        hooks::hold(hooks::SCAN_EXECUTE);
        let Some(scan) = self.scan.take() else {
            self.outcome = Some(Err(FfiError::panic()));
            return;
        };
        let result = scan.run();
        #[cfg(feature = "node-test-hooks")]
        hooks::fire(hooks::SCAN_PACK);
        #[cfg(feature = "node-test-hooks")]
        hooks::hold(hooks::SCAN_PACK);
        // The required findings of each finding, as the C ABI returns them.
        let required: Vec<_> = (0..result.count())
            .map(|index| result.required_findings(index).unwrap_or(&[]))
            .collect();
        let packed = pack::pack(
            result.findings(),
            &required,
            &result.status(),
            self.max_result_bytes,
        );
        // The outcome is freed here, on the pool thread.
        drop(result);
        self.outcome = Some(packed);
        #[cfg(feature = "node-test-hooks")]
        hooks::note_scan();
    }

    fn panicked(&mut self) {
        self.scan = None;
        self.outcome = Some(Err(FfiError::panic()));
    }

    fn finish(self, env: Env<'_>) -> Outcome<napi_value> {
        let bytes = self.outcome.unwrap_or_else(|| Err(FfiError::panic()))?;
        env.array_buffer(&bytes)
    }
}

/// Drops a closed engine's reference on the pool thread, where freeing the
/// last one does not stall the JavaScript thread.
struct CloseTask {
    engine: Option<Arc<EngineHandle>>,
}

impl Task for CloseTask {
    fn execute(&mut self) {
        drop(self.engine.take());
    }

    fn panicked(&mut self) {}

    fn finish(self, env: Env<'_>) -> Outcome<napi_value> {
        env.undefined()
    }
}

/// Runs the body of a function that returns a value. A failure or a panic
/// throws `{ status, message }`.
fn sync_entry<const N: usize>(
    env: napi_env,
    info: napi_callback_info,
    body: impl FnOnce(Env<'_>, [napi_value; N]) -> Outcome<napi_value>,
) -> napi_value {
    // SAFETY: Node passed `env` to this callback.
    let env = unsafe { Env::new(env) };
    let outcome = catch_unwind(AssertUnwindSafe(|| body(env, env.args::<N>(info)?)))
        .unwrap_or_else(|_| Err(Failure::panic()));
    match outcome {
        Ok(value) => value,
        Err(failure) => {
            let _ = catch_unwind(AssertUnwindSafe(|| env.throw(&failure)));
            ptr::null_mut()
        }
    }
}

/// Runs the body of a function that returns a Promise. The body queues a
/// task or fails; a failure or a panic rejects the Promise with
/// `{ status, message }`. It never throws, unless Node cannot make a
/// Promise at all.
fn promise_entry<const N: usize, T: Task>(
    env: napi_env,
    info: napi_callback_info,
    body: impl FnOnce(Env<'_>, [napi_value; N]) -> Outcome<Start<T>>,
) -> napi_value {
    // SAFETY: Node passed `env` to this callback.
    let env = unsafe { Env::new(env) };
    let made =
        catch_unwind(AssertUnwindSafe(|| env.promise())).unwrap_or_else(|_| Err(Failure::panic()));
    let (deferred, promise) = match made {
        Ok(made) => made,
        Err(failure) => {
            let _ = catch_unwind(AssertUnwindSafe(|| env.throw(&failure)));
            return ptr::null_mut();
        }
    };
    let start = catch_unwind(AssertUnwindSafe(|| body(env, env.args::<N>(info)?)))
        .unwrap_or_else(|_| Err(Failure::panic()));
    let _ = catch_unwind(AssertUnwindSafe(|| match start {
        Ok(Start::Queue(task)) => {
            if let Err((deferred, failure)) = queue(env, deferred, task) {
                env.settle(deferred, Err(failure));
            }
        }
        Ok(Start::Resolve) => {
            let value = env.undefined();
            env.settle(deferred, value);
        }
        Err(failure) => env.settle(deferred, Err(failure)),
    }));
    promise
}

/// What a Promise function does after its checks.
enum Start<T> {
    /// Queue the task, which settles the Promise.
    Queue(T),
    /// Resolve the Promise with `undefined` now.
    Resolve,
}

/// `engineNew(config, ruleIds, options, ignoreFiles, baseline)`: builds an
/// engine on the pool. `ignoreFiles` is `undefined` or an array of strings
/// and `Uint8Array`s, and `baseline` is `undefined`, a string or a
/// `Uint8Array`.
unsafe extern "C" fn engine_new(env: napi_env, info: napi_callback_info) -> napi_value {
    promise_entry::<5, BuildTask>(
        env,
        info,
        |env, [config, rule_ids, slots, ignore_files, baseline]| {
            let slots = env.slots(slots, "options", ENGINE_SLOTS)?;
            let settings = options::engine_settings(&slots)?;
            let mut options = settings.options;
            match env.type_of(config)? {
                NAPI_UNDEFINED => {}
                NAPI_STRING => options.set_config(&env.string(config, "config")?),
                NAPI_OBJECT => options.set_config(&env.bytes(config, "config")?),
                _ => return Err(Failure::invalid("config must be a string or a Uint8Array")),
            }
            if !env.is_undefined(rule_ids)? {
                let ids = env.array(rule_ids, "ruleIds")?;
                if ids.is_empty() {
                    return Err(Failure::invalid("ruleIds must name at least one rule"));
                }
                for id in ids {
                    let id = env.string(id, "each rule ID")?;
                    // Node-API writes a string as UTF-8, so the UTF-8 check of
                    // `add_rule_id` does not fail here.
                    options
                        .add_rule_id(&id)
                        .map_err(|status| Failure::new(status, "a rule ID is not UTF-8"))?;
                }
            }
            if !env.is_undefined(ignore_files)? {
                for file in env.array(ignore_files, "ignoreFiles")? {
                    let bytes = match env.type_of(file)? {
                        NAPI_STRING => env.string(file, "an ignore file")?,
                        NAPI_OBJECT => env.bytes(file, "an ignore file")?,
                        _ => {
                            return Err(Failure::invalid(
                                "each ignore file must be a string or a Uint8Array",
                            ));
                        }
                    };
                    options.add_ignore_file(&bytes);
                }
            }
            let baseline = match env.type_of(baseline)? {
                NAPI_UNDEFINED => None,
                NAPI_STRING => Some(env.string(baseline, "baseline")?),
                NAPI_OBJECT => Some(env.bytes(baseline, "baseline")?),
                _ => {
                    return Err(Failure::invalid(
                        "baseline must be a string or a Uint8Array",
                    ));
                }
            };
            if let Some(bytes) = baseline {
                options.set_baseline(&bytes);
            }
            Ok(Start::Queue(BuildTask {
                options,
                max_result_bytes: settings.max_result_bytes,
                outcome: None,
            }))
        },
    )
}

/// `engineInfo(engine)`: workers, limits and rules.
unsafe extern "C" fn engine_info(env: napi_env, info: napi_callback_info) -> napi_value {
    sync_entry::<1>(env, info, |env, [engine]| {
        let slot: &EngineSlot = env.handle(engine)?;
        let engine = slot.engine()?;
        let result = env.object()?;
        #[expect(clippy::cast_precision_loss, reason = "at most 256 workers")]
        env.set(result, "workers\0", env.double(engine.workers() as f64)?)?;
        env.set(result, "maxInputBytes\0", env.limit(slot.max_input_bytes)?)?;
        env.set(
            result,
            "maxResultBytes\0",
            env.limit(slot.max_result_bytes)?,
        )?;
        let rules = engine.rules();
        let mut array = ptr::null_mut();
        // SAFETY: the out pointer is valid for one write.
        let status =
            unsafe { sys::napi_create_array_with_length(env.raw, rules.len(), &raw mut array) };
        check("napi_create_array_with_length", status)?;
        for (index, rule) in rules.enumerate() {
            let object = env.object()?;
            env.set(object, "id\0", env.text(rule.id)?)?;
            env.set(object, "description\0", env.text(rule.description)?)?;
            env.set(
                object,
                "tags\0",
                env.strings(rule.tags.iter().map(String::as_str))?,
            )?;
            env.set(
                object,
                "keywords\0",
                env.strings(rule.keywords.iter().map(String::as_str))?,
            )?;
            let index = u32::try_from(index).map_err(|_| Failure::invalid("too many rules"))?;
            // SAFETY: `array` is an array of this callback.
            let status = unsafe { sys::napi_set_element(env.raw, array, index, object) };
            check("napi_set_element", status)?;
        }
        env.set(result, "rules\0", array)?;
        Ok(result)
    })
}

/// `engineClose(engine)`: closes the engine handle and frees the engine on
/// the pool once no scan holds it.
unsafe extern "C" fn engine_close(env: napi_env, info: napi_callback_info) -> napi_value {
    promise_entry::<1, CloseTask>(env, info, |env, [engine]| {
        let slot: &EngineSlot = env.handle(engine)?;
        let taken = slot.engine.borrow_mut().take();
        Ok(match taken {
            Some(engine) => Start::Queue(CloseTask {
                engine: Some(engine),
            }),
            None => Start::Resolve,
        })
    })
}

/// `inputNew(bytes)`: copies a `Uint8Array` into a new input handle.
unsafe extern "C" fn input_new(env: napi_env, info: napi_callback_info) -> napi_value {
    sync_entry::<1>(env, info, |env, [bytes]| {
        let bytes = env.bytes(bytes, "input")?;
        env.external(InputSlot(RefCell::new(Some(bytes))))
    })
}

/// `inputFree(input)`: drops the copy of an input that no scan took.
unsafe extern "C" fn input_free(env: napi_env, info: napi_callback_info) -> napi_value {
    sync_entry::<1>(env, info, |env, [input]| {
        let slot: &InputSlot = env.handle(input)?;
        drop(slot.0.borrow_mut().take());
        env.undefined()
    })
}

/// `cancelNew()`: a new cancel handle.
unsafe extern "C" fn cancel_new(env: napi_env, info: napi_callback_info) -> napi_value {
    sync_entry::<0>(env, info, |env, []| env.external(CancelHandle::default()))
}

/// `cancelSet(cancel)`: sets the flag of a cancel handle.
unsafe extern "C" fn cancel_set(env: napi_env, info: napi_callback_info) -> napi_value {
    sync_entry::<1>(env, info, |env, [cancel]| {
        let cancel: &CancelHandle = env.handle(cancel)?;
        cancel.set();
        env.undefined()
    })
}

/// `scan(engine, input, path, overrides, cancel, msLeft)`: prepares a scan
/// on this thread and runs it on the pool.
unsafe extern "C" fn scan(env: napi_env, info: napi_callback_info) -> napi_value {
    let start = Instant::now();
    promise_entry::<6, ScanTask>(
        env,
        info,
        |env, [engine, input, path, overrides, cancel, ms_left]| {
            let slot: &EngineSlot = env.handle(engine)?;
            // A path is a string or the bytes of a Uint8Array. Its length
            // is checked before a long path is copied.
            let path = match env.type_of(path)? {
                NAPI_UNDEFINED => Vec::new(),
                NAPI_STRING => {
                    let len = env.utf8_len(path)?;
                    check_path_len(len)?;
                    env.utf8(path, len)?
                }
                NAPI_OBJECT => env.bytes_within(path, "path", |len| Ok(check_path_len(len)?))?,
                _ => return Err(Failure::invalid("path must be a string or a Uint8Array")),
            };
            let overrides = if env.is_undefined(overrides)? {
                None
            } else {
                Some(env.slots(overrides, "overrides", DETECTION_SLOTS)?)
            };
            let cancel = if env.is_undefined(cancel)? {
                None
            } else {
                let cancel: &CancelHandle = env.handle(cancel)?;
                Some(cancel.flag())
            };
            let ms_left = match env.type_of(ms_left)? {
                NAPI_UNDEFINED => None,
                NAPI_NUMBER => Some(env.number(ms_left)?),
                _ => return Err(Failure::invalid("msLeft must be a number")),
            };
            // Check the arguments, then the size, then whether the engine
            // is closed, before the input is taken or copied.
            options::scan_request(&path, overrides.as_deref(), ms_left)?;
            // A string is measured once, since strings do not change.
            let input = if env.type_of(input)? == NAPI_STRING {
                let len = env.utf8_len(input)?;
                check_size(slot, len)?;
                Input::Text(input, len)
            } else {
                let input_slot: &InputSlot = env.handle(input)?;
                let len = input_slot
                    .0
                    .borrow()
                    .as_ref()
                    .map(Vec::len)
                    .ok_or_else(|| Failure::invalid("the input handle was already used"))?;
                check_size(slot, len)?;
                Input::Handle(input_slot)
            };
            let engine = slot.engine()?;
            let bytes = match input {
                Input::Text(text, len) => env.utf8(text, len)?,
                Input::Handle(input_slot) => input_slot
                    .0
                    .borrow_mut()
                    .take()
                    .ok_or_else(|| Failure::invalid("the input handle was already used"))?,
            };
            // The time left counts from the call, so encoding counts too.
            let elapsed = start.elapsed().as_secs_f64() * 1000.0;
            let ms_left = ms_left.map(|ms| (ms - elapsed).max(0.0));
            let request = options::scan_request(&path, overrides.as_deref(), ms_left)?;
            let scan = engine.prepare_scan(bytes, &request, cancel)?;
            Ok(Start::Queue(ScanTask {
                scan: Some(scan),
                max_result_bytes: slot.max_result_bytes,
                outcome: None,
            }))
        },
    )
}

/// The input of a scan, after its size check: a string and its UTF-8
/// length, or an input handle.
enum Input<'a> {
    Text(napi_value, usize),
    Handle(&'a InputSlot),
}

/// The input size check, with the limit that the engine had when it was
/// built, so it also applies after close.
fn check_size(slot: &EngineSlot, len: usize) -> Outcome<()> {
    Ok(check_input_size(len, slot.max_input_bytes)?)
}

/// A method property.
const fn method(name: &'static str, function: napi_callback) -> napi_property_descriptor {
    napi_property_descriptor {
        utf8name: name.as_ptr().cast(),
        name: ptr::null_mut(),
        method: function,
        getter: None,
        setter: None,
        value: ptr::null_mut(),
        attributes: NAPI_ENUMERABLE,
        data: ptr::null_mut(),
    }
}

/// A value property.
fn constant(name: &'static str, value: napi_value) -> napi_property_descriptor {
    napi_property_descriptor {
        value,
        method: None,
        ..method(name, None)
    }
}

/// Fills `exports` with the native functions, the version constants and the
/// digest of the built-in rules.
fn register(env: Env<'_>, exports: napi_value) -> Outcome<napi_value> {
    let properties = [
        method("engineNew\0", Some(engine_new)),
        method("engineInfo\0", Some(engine_info)),
        method("engineClose\0", Some(engine_close)),
        method("inputNew\0", Some(input_new)),
        method("inputFree\0", Some(input_free)),
        method("cancelNew\0", Some(cancel_new)),
        method("cancelSet\0", Some(cancel_set)),
        method("scan\0", Some(scan)),
        #[cfg(feature = "node-test-hooks")]
        method("testPanic\0", Some(hooks::test_panic)),
        #[cfg(feature = "node-test-hooks")]
        method("testCopiedBytes\0", Some(hooks::test_copied_bytes)),
        #[cfg(feature = "node-test-hooks")]
        method("testHold\0", Some(hooks::test_hold)),
        #[cfg(feature = "node-test-hooks")]
        method("testHoldAtPoll\0", Some(hooks::test_hold_at_poll)),
        #[cfg(feature = "node-test-hooks")]
        method("testHeld\0", Some(hooks::test_held)),
        #[cfg(feature = "node-test-hooks")]
        method("testRelease\0", Some(hooks::test_release)),
        #[cfg(feature = "node-test-hooks")]
        method("testNoteScans\0", Some(hooks::test_note_scans)),
        constant("version\0", env.text(VERSION)?),
        constant("nativeAbi\0", env.double(f64::from(NATIVE_ABI))?),
        constant("builtinRulesSha256\0", env.text(BUILTIN_RULES_SHA256)?),
        constant(
            "resultFormat\0",
            env.double(f64::from(pack::FORMAT_VERSION))?,
        ),
        constant("napiVersion\0", env.double(f64::from(NAPI_VERSION))?),
    ];
    // SAFETY: `exports` is the exports object of this callback, and every
    // descriptor has a NUL-terminated name and a value or a method.
    let status = unsafe {
        sys::napi_define_properties(env.raw, exports, properties.len(), properties.as_ptr())
    };
    check("napi_define_properties", status)?;
    Ok(exports)
}

/// Declares the Node-API version of the addon.
#[unsafe(no_mangle)]
pub extern "C" fn node_api_module_get_api_version_v1() -> i32 {
    NAPI_VERSION
}

/// Registers the addon in one environment. Node calls it once for each
/// environment that loads the addon: the main thread and each Worker.
///
/// When a Node-API function is missing from the host process on Windows,
/// it registers no function and no version constant, only the string
/// `missingNodeApi`, the name of the first missing function, if the
/// functions that set it are there. The TypeScript loader then names the
/// cause.
///
/// # Safety
///
/// Node calls it with the environment and exports object of a module load.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn napi_register_module_v1(env: napi_env, exports: napi_value) -> napi_value {
    catch_unwind(AssertUnwindSafe(|| {
        if let Err(missing) = sys::resolve() {
            // SAFETY: Node passed `env` to this callback. A wrapper whose
            // function is missing returns a failure status.
            let env = unsafe { Env::new(env) };
            if let Ok(name) = env.text(missing) {
                let _ = env.set(exports, "missingNodeApi\0", name);
            }
            env.clear_exception();
            return exports;
        }
        if !PINNED.swap(true, Ordering::AcqRel) && !sys::pin_own_image() {
            PINNED.store(false, Ordering::Release);
        }
        // SAFETY: Node passed `env` to this callback.
        let env = unsafe { Env::new(env) };
        register(env, exports).unwrap_or_else(|failure| {
            env.throw(&failure);
            ptr::null_mut()
        })
    }))
    .unwrap_or(ptr::null_mut())
}

/// Holds a scan at a cancellation poll that `testHoldAtPoll()` chose. The
/// scan signal calls it in the test addon at the start of each poll.
#[cfg(feature = "node-test-hooks")]
pub(crate) fn test_poll() {
    hooks::poll();
}

/// Test hooks that make a callback panic, hold scans on their pool threads,
/// note finished scans, and count the bytes copied out of JavaScript
/// values. They exist only in the test addon, which the `node-test-hooks`
/// feature builds; the shipped addon has none of the `test*` functions and
/// none of these checks.
#[cfg(feature = "node-test-hooks")]
mod hooks {
    use std::cell::Cell;
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Condvar, Mutex, PoisonError};

    use super::{Outcome, sync_entry};
    use crate::node::sys::{napi_callback_info, napi_env, napi_value};

    /// No panic.
    pub(super) const OFF: u32 = 0;
    /// Panic in the scan's work callback before the scan.
    pub(super) const SCAN_EXECUTE: u32 = 1;
    /// Panic in the scan's work callback after the scan, before packing.
    pub(super) const SCAN_PACK: u32 = 2;
    /// Panic in a completion callback.
    pub(super) const SCAN_COMPLETE: u32 = 3;
    /// Panic in the engine build's work callback.
    pub(super) const BUILD_EXECUTE: u32 = 4;
    /// Hold at a cancellation poll of the engine, inside the scan.
    const SCAN_POLL: u32 = 5;

    /// The armed hook. It fires once.
    static ARMED: AtomicU32 = AtomicU32::new(OFF);

    /// Panics if `point` is armed, and disarms it.
    pub(super) fn fire(point: u32) {
        if ARMED
            .compare_exchange(point, OFF, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            panic!("rustleaks test hook panic at point {point}");
        }
    }

    thread_local! {
        /// Bytes that this thread copied out of JavaScript strings and
        /// typed arrays.
        static COPIED: Cell<usize> = const { Cell::new(0) };
    }

    /// Counts `len` bytes copied out of a JavaScript value.
    pub(super) fn copied(len: usize) {
        COPIED.with(|copied| copied.set(copied.get().saturating_add(len)));
    }

    /// `testCopiedBytes()`: the bytes that this thread copied out of
    /// JavaScript strings and typed arrays so far.
    pub(super) unsafe extern "C" fn test_copied_bytes(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<0>(env, info, |env, []| -> Outcome<napi_value> {
            #[expect(
                clippy::cast_precision_loss,
                reason = "tests copy far less than 2^53 bytes"
            )]
            env.double(COPIED.with(Cell::get) as f64)
        })
    }

    /// The hold point and the scans that wait there. `releases` counts
    /// `testRelease()` calls, so that a waiting scan sees its release. For
    /// `SCAN_POLL`, `polls` counts the cancellation polls since
    /// `testHoldAtPoll()`, and the scan holds at poll `target`.
    struct Gate {
        point: u32,
        held: u32,
        releases: u64,
        polls: u64,
        target: u64,
    }

    static GATE: Mutex<Gate> = Mutex::new(Gate {
        point: OFF,
        held: 0,
        releases: 0,
        polls: 0,
        target: 0,
    });
    static RELEASED: Condvar = Condvar::new();

    /// Waits on this pool thread while `point` is the hold point, until
    /// `testRelease()`.
    pub(super) fn hold(point: u32) {
        let gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
        if gate.point == point {
            wait(gate);
        }
    }

    /// Counts a cancellation poll and waits at the chosen one, until
    /// `testRelease()`. The poll then reads the cancel flag and the deadline
    /// as they are after the release.
    pub(super) fn poll() {
        let mut gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
        if gate.point != SCAN_POLL {
            return;
        }
        gate.polls += 1;
        if gate.polls == gate.target {
            wait(gate);
        }
    }

    fn wait(mut gate: std::sync::MutexGuard<'_, Gate>) {
        let releases = gate.releases;
        gate.held += 1;
        while gate.releases == releases {
            gate = RELEASED.wait(gate).unwrap_or_else(PoisonError::into_inner);
        }
        gate.held -= 1;
    }

    /// Whether each finished scan writes a line to standard error.
    static NOTE_SCANS: AtomicBool = AtomicBool::new(false);

    /// Writes `rustleaks test hook: scan finished` to standard error when
    /// `testNoteScans(1)` armed it.
    pub(super) fn note_scan() {
        if NOTE_SCANS.load(Ordering::Acquire) {
            let _ = writeln!(std::io::stderr(), "rustleaks test hook: scan finished");
        }
    }

    /// `testHold(point)`: makes every scan wait at `SCAN_EXECUTE` (before
    /// the scan) or `SCAN_PACK` (after it) until `testRelease()`, or with 0
    /// holds no further scan.
    #[expect(
        clippy::float_cmp,
        reason = "a hold point is a small integer, exact in f64"
    )]
    pub(super) unsafe extern "C" fn test_hold(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<1>(env, info, |env, [point]| -> Outcome<napi_value> {
            let point = env.number(point)?;
            let point = [OFF, SCAN_EXECUTE, SCAN_PACK]
                .into_iter()
                .find(|known| f64::from(*known) == point)
                .ok_or_else(|| super::Failure::invalid("unknown test hold point"))?;
            GATE.lock().unwrap_or_else(PoisonError::into_inner).point = point;
            env.undefined()
        })
    }

    /// `testHoldAtPoll(poll)`: makes the scan that polls its cancellation
    /// signal for the `poll`-th time, counting from this call, wait inside
    /// the engine until `testRelease()`.
    pub(super) unsafe extern "C" fn test_hold_at_poll(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<1>(env, info, |env, [poll]| -> Outcome<napi_value> {
            let poll = env.number(poll)?;
            if !(1.0..=1e6).contains(&poll) || poll.fract() != 0.0 {
                return Err(super::Failure::invalid(
                    "the poll must be a whole number from 1",
                ));
            }
            let mut gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
            gate.point = SCAN_POLL;
            gate.polls = 0;
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "the poll is a whole number from 1 to 10^6"
            )]
            {
                gate.target = poll as u64;
            }
            drop(gate);
            env.undefined()
        })
    }

    /// `testHeld()`: the number of scans that wait at the hold point.
    pub(super) unsafe extern "C" fn test_held(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<0>(env, info, |env, []| -> Outcome<napi_value> {
            let held = GATE.lock().unwrap_or_else(PoisonError::into_inner).held;
            env.double(f64::from(held))
        })
    }

    /// `testRelease()`: lets every waiting scan go on and holds no further
    /// scan.
    pub(super) unsafe extern "C" fn test_release(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<0>(env, info, |env, []| -> Outcome<napi_value> {
            let mut gate = GATE.lock().unwrap_or_else(PoisonError::into_inner);
            gate.point = OFF;
            gate.releases += 1;
            RELEASED.notify_all();
            drop(gate);
            env.undefined()
        })
    }

    /// `testNoteScans(on)`: 1 makes each finished scan write a line to
    /// standard error, 0 stops it.
    pub(super) unsafe extern "C" fn test_note_scans(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<1>(env, info, |env, [on]| -> Outcome<napi_value> {
            NOTE_SCANS.store(env.number(on)? != 0.0, Ordering::Release);
            env.undefined()
        })
    }

    /// `testPanic(point)`: arms one hook point, or 0 to disarm.
    #[expect(
        clippy::float_cmp,
        reason = "a hook point is a small integer, exact in f64"
    )]
    pub(super) unsafe extern "C" fn test_panic(
        env: napi_env,
        info: napi_callback_info,
    ) -> napi_value {
        sync_entry::<1>(env, info, |env, [point]| -> Outcome<napi_value> {
            let point = env.number(point)?;
            let point = [OFF, SCAN_EXECUTE, SCAN_PACK, SCAN_COMPLETE, BUILD_EXECUTE]
                .into_iter()
                .find(|known| f64::from(*known) == point)
                .ok_or_else(|| super::Failure::invalid("unknown test hook point"))?;
            ARMED.store(point, Ordering::Release);
            env.undefined()
        })
    }
}
