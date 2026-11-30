//! Node-API functions and the few system functions that the Node module
//! needs, declared by hand from `js_native_api.h`, `js_native_api_types.h`,
//! `node_api.h` and `node_api_types.h` of Node-API version 8.
//!
//! This is the only file of the crate with foreign function declarations.
//!
//! On Linux and macOS the Node-API functions are imported by name, and the
//! dynamic loader binds them to the functions of the Node process that
//! loads the addon. Windows has no such lookup for a DLL, so [`resolve`]
//! finds each function with `GetModuleHandleW` and `GetProcAddress` in a
//! module that the process loaded already: the executable, or else
//! `node.dll` or `libnode.dll`. The wrappers below call through the
//! addresses it stored. On every system the functions are
//! called the same way, as `sys::napi_create_object(env, &mut value)`.

#![expect(
    non_camel_case_types,
    reason = "the types keep the names of the Node-API headers"
)]

use std::ffi::{c_char, c_void};
use std::marker::{PhantomData, PhantomPinned};

/// An opaque Node-API type, used only behind a pointer.
macro_rules! opaque {
    ($($name:ident),* $(,)?) => {
        $(
            #[repr(C)]
            #[doc(hidden)]
            pub struct $name {
                _data: [u8; 0],
                _marker: PhantomData<(*mut u8, PhantomPinned)>,
            }
        )*
    };
}

opaque!(
    napi_env__,
    napi_value__,
    napi_callback_info__,
    napi_deferred__,
    napi_async_work__,
);

/// `napi_env`: the environment of one JavaScript thread.
pub type napi_env = *mut napi_env__;
/// `napi_value`: a JavaScript value, valid until its handle scope closes.
pub type napi_value = *mut napi_value__;
/// `napi_callback_info`: the arguments of a native function call.
pub type napi_callback_info = *mut napi_callback_info__;
/// `napi_deferred`: the resolver of one Promise.
pub type napi_deferred = *mut napi_deferred__;
/// `napi_async_work`: one item of work on Node's thread pool.
pub type napi_async_work = *mut napi_async_work__;

/// `napi_status`, a C enum.
pub type napi_status = i32;
/// `napi_ok`.
pub const NAPI_OK: napi_status = 0;
/// `napi_cancelled`.
pub const NAPI_CANCELLED: napi_status = 11;
/// The status the Windows wrappers return when [`resolve`] did not find
/// the function: `napi_generic_failure`.
pub const NAPI_GENERIC_FAILURE: napi_status = 9;

/// `napi_valuetype`, a C enum.
pub type napi_valuetype = i32;
/// `napi_undefined`.
pub const NAPI_UNDEFINED: napi_valuetype = 0;
/// `napi_number`.
pub const NAPI_NUMBER: napi_valuetype = 3;
/// `napi_string`.
pub const NAPI_STRING: napi_valuetype = 4;
/// `napi_object`.
pub const NAPI_OBJECT: napi_valuetype = 6;
/// `napi_external`.
pub const NAPI_EXTERNAL: napi_valuetype = 8;

/// `napi_typedarray_type`, a C enum.
pub type napi_typedarray_type = i32;
/// `napi_uint8_array`.
pub const NAPI_UINT8_ARRAY: napi_typedarray_type = 1;
/// `napi_float64_array`.
pub const NAPI_FLOAT64_ARRAY: napi_typedarray_type = 8;

/// `napi_property_attributes`, a C enum.
pub type napi_property_attributes = i32;
/// `napi_enumerable`.
pub const NAPI_ENUMERABLE: napi_property_attributes = 1 << 1;

/// `napi_callback`.
pub type napi_callback = Option<unsafe extern "C" fn(napi_env, napi_callback_info) -> napi_value>;
/// `napi_finalize`, which is also `node_api_basic_finalize` without
/// `NAPI_EXPERIMENTAL`.
pub type napi_finalize = Option<unsafe extern "C" fn(napi_env, *mut c_void, *mut c_void)>;
/// `napi_async_execute_callback`.
pub type napi_async_execute_callback = Option<unsafe extern "C" fn(napi_env, *mut c_void)>;
/// `napi_async_complete_callback`.
pub type napi_async_complete_callback =
    Option<unsafe extern "C" fn(napi_env, napi_status, *mut c_void)>;

/// `napi_property_descriptor`.
#[repr(C)]
pub struct napi_property_descriptor {
    /// Property name as a NUL-terminated UTF-8 string, or null.
    pub utf8name: *const c_char,
    /// Property name as a value, or null.
    pub name: napi_value,
    /// Method, or `None`.
    pub method: napi_callback,
    /// Getter, or `None`.
    pub getter: napi_callback,
    /// Setter, or `None`.
    pub setter: napi_callback,
    /// Value, or null.
    pub value: napi_value,
    /// Attributes.
    pub attributes: napi_property_attributes,
    /// Data passed to the callbacks.
    pub data: *mut c_void,
}

/// `napi_type_tag`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct napi_type_tag {
    /// Low 64 bits.
    pub lower: u64,
    /// High 64 bits.
    pub upper: u64,
}

/// Declares each Node-API function once. Every function returns
/// `napi_status`.
macro_rules! node_api {
    ($(fn $name:ident($($arg:ident: $type:ty),* $(,)?);)*) => {
        #[cfg(not(windows))]
        unsafe extern "C" {
            $(
                #[doc = concat!("`", stringify!($name), "` of Node-API version 8.")]
                pub fn $name($($arg: $type),*) -> napi_status;
            )*
        }

        #[cfg(windows)]
        #[expect(non_upper_case_globals, reason = "each address has its function's name")]
        mod address {
            use std::ffi::c_void;
            use std::sync::atomic::AtomicPtr;
            $(
                pub(super) static $name: AtomicPtr<c_void> =
                    AtomicPtr::new(std::ptr::null_mut());
            )*
        }

        $(
            #[cfg(windows)]
            #[doc = concat!("`", stringify!($name), "` of Node-API version 8, through the address that [`resolve`] found.")]
            ///
            /// # Safety
            ///
            /// The Node-API rules for this function: the arguments are valid
            /// for it and the call is made on the thread of `env`.
            pub unsafe fn $name($($arg: $type),*) -> napi_status {
                let found = address::$name.load(std::sync::atomic::Ordering::Acquire);
                // SAFETY: `resolve` stores only the address of the export of
                // this name in a Node module of the process, whose type is
                // the signature declared here, or null. A null pointer is
                // `None` in the `Option` of a function pointer.
                let function = unsafe {
                    std::mem::transmute::<
                        *mut c_void,
                        Option<unsafe extern "C" fn($($type),*) -> napi_status>,
                    >(found)
                };
                match function {
                    // SAFETY: the caller follows the Node-API rules.
                    Some(function) => unsafe { function($($arg),*) },
                    None => NAPI_GENERIC_FAILURE,
                }
            }
        )*

        /// Finds every Node-API function in one module of the process: the
        /// executable, or else `node.dll` or `libnode.dll` when the process
        /// loaded one of them already, as a host that embeds Node as a DLL
        /// does. It loads no module. When no module has every function, it
        /// stores what the first module that exports any of them has, or
        /// else what the first module has, and returns the name of the
        /// first function missing there, which the addon then registers as
        /// `missingNodeApi`. An executable that embeds Node as a DLL
        /// exports none of them, so its missing name would not help.
        ///
        /// # Errors
        ///
        /// Returns the name of the first missing function.
        #[cfg(windows)]
        pub fn resolve() -> Result<(), &'static str> {
            let mut first: Option<(*mut c_void, usize, &'static str)> = None;
            for name in HOST_MODULES {
                // SAFETY: a null name asks for the executable of the
                // process, and a name, a NUL-terminated UTF-16 string, asks
                // only for a DLL that the process loaded already. A module
                // that exports Node-API to this addon stays loaded while
                // JavaScript runs, so the handle and the addresses found in
                // it stay valid while the addon is called.
                let module = unsafe {
                    GetModuleHandleW(name.map_or(std::ptr::null(), <[u16]>::as_ptr))
                };
                if module.is_null() {
                    continue;
                }
                let (found, missing) = exported(module);
                let Some(missing) = missing else {
                    store(module);
                    return Ok(());
                };
                if first.is_none_or(|(_, kept, _)| kept == 0 && found > 0) {
                    first = Some((module, found, missing));
                }
            }
            let Some((module, _, missing)) = first else {
                return Err("GetModuleHandleW");
            };
            store(module);
            Err(missing)
        }

        /// How many Node-API functions `module` exports, and the first one
        /// that it does not export.
        #[cfg(windows)]
        fn exported(module: *mut c_void) -> (usize, Option<&'static str>) {
            let mut found = 0;
            let mut missing = None;
            $(
                // SAFETY: `module` is a module handle and the name is a
                // NUL-terminated ASCII string.
                let address = unsafe {
                    GetProcAddress(module, concat!(stringify!($name), "\0").as_ptr().cast())
                };
                if address.is_null() {
                    missing.get_or_insert(stringify!($name));
                } else {
                    found += 1;
                }
            )*
            (found, missing)
        }

        /// Stores the address of each Node-API function in `module`, or
        /// null for one that it does not export.
        #[cfg(windows)]
        fn store(module: *mut c_void) {
            $(
                // SAFETY: as in `exported`.
                let found = unsafe {
                    GetProcAddress(module, concat!(stringify!($name), "\0").as_ptr().cast())
                };
                address::$name.store(found, std::sync::atomic::Ordering::Release);
            )*
        }
    };
}

/// The modules that [`resolve`] searches, in order: the executable, then
/// the DLL names of Node built as a shared library.
#[cfg(windows)]
const HOST_MODULES: [Option<&[u16]>; 3] = [None, Some(&NODE_DLL), Some(&LIBNODE_DLL)];

#[cfg(windows)]
const NODE_DLL: [u16; 9] = wide(b"node.dll\0");

#[cfg(windows)]
const LIBNODE_DLL: [u16; 12] = wide(b"libnode.dll\0");

/// An ASCII string as UTF-16.
#[cfg(windows)]
const fn wide<const N: usize>(ascii: &[u8; N]) -> [u16; N] {
    let mut wide = [0; N];
    let mut index = 0;
    while index < N {
        wide[index] = u16::from_le_bytes([ascii[index], 0]);
        index += 1;
    }
    wide
}

/// On Linux and macOS the loader binds the functions, so there is nothing
/// to find.
///
/// # Errors
///
/// Never returns an error.
#[cfg(not(windows))]
pub const fn resolve() -> Result<(), &'static str> {
    Ok(())
}

node_api! {
    fn napi_define_properties(
        env: napi_env,
        object: napi_value,
        property_count: usize,
        properties: *const napi_property_descriptor,
    );
    fn napi_get_cb_info(
        env: napi_env,
        cbinfo: napi_callback_info,
        argc: *mut usize,
        argv: *mut napi_value,
        this_arg: *mut napi_value,
        data: *mut *mut c_void,
    );
    fn napi_typeof(env: napi_env, value: napi_value, result: *mut napi_valuetype);
    fn napi_get_value_double(env: napi_env, value: napi_value, result: *mut f64);
    fn napi_get_value_string_utf8(
        env: napi_env,
        value: napi_value,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    );
    fn napi_is_array(env: napi_env, value: napi_value, result: *mut bool);
    fn napi_get_array_length(env: napi_env, value: napi_value, result: *mut u32);
    fn napi_get_element(env: napi_env, object: napi_value, index: u32, result: *mut napi_value);
    fn napi_get_typedarray_info(
        env: napi_env,
        typedarray: napi_value,
        r#type: *mut napi_typedarray_type,
        length: *mut usize,
        data: *mut *mut c_void,
        arraybuffer: *mut napi_value,
        byte_offset: *mut usize,
    );
    fn napi_is_arraybuffer(env: napi_env, value: napi_value, result: *mut bool);
    fn napi_is_detached_arraybuffer(env: napi_env, value: napi_value, result: *mut bool);
    fn napi_create_object(env: napi_env, result: *mut napi_value);
    fn napi_set_named_property(
        env: napi_env,
        object: napi_value,
        utf8name: *const c_char,
        value: napi_value,
    );
    fn napi_create_double(env: napi_env, value: f64, result: *mut napi_value);
    fn napi_create_string_utf8(
        env: napi_env,
        str: *const c_char,
        length: usize,
        result: *mut napi_value,
    );
    fn napi_create_array_with_length(env: napi_env, length: usize, result: *mut napi_value);
    fn napi_set_element(env: napi_env, object: napi_value, index: u32, value: napi_value);
    fn napi_get_undefined(env: napi_env, result: *mut napi_value);
    fn napi_create_external(
        env: napi_env,
        data: *mut c_void,
        finalize_cb: napi_finalize,
        finalize_hint: *mut c_void,
        result: *mut napi_value,
    );
    fn napi_get_value_external(env: napi_env, value: napi_value, result: *mut *mut c_void);
    fn napi_type_tag_object(env: napi_env, value: napi_value, type_tag: *const napi_type_tag);
    fn napi_check_object_type_tag(
        env: napi_env,
        value: napi_value,
        type_tag: *const napi_type_tag,
        result: *mut bool,
    );
    fn napi_create_promise(env: napi_env, deferred: *mut napi_deferred, promise: *mut napi_value);
    fn napi_resolve_deferred(env: napi_env, deferred: napi_deferred, resolution: napi_value);
    fn napi_reject_deferred(env: napi_env, deferred: napi_deferred, rejection: napi_value);
    fn napi_create_async_work(
        env: napi_env,
        async_resource: napi_value,
        async_resource_name: napi_value,
        execute: napi_async_execute_callback,
        complete: napi_async_complete_callback,
        data: *mut c_void,
        result: *mut napi_async_work,
    );
    fn napi_queue_async_work(env: napi_env, work: napi_async_work);
    fn napi_delete_async_work(env: napi_env, work: napi_async_work);
    fn napi_create_arraybuffer(
        env: napi_env,
        byte_length: usize,
        data: *mut *mut c_void,
        result: *mut napi_value,
    );
    fn napi_throw(env: napi_env, error: napi_value);
    fn napi_is_exception_pending(env: napi_env, result: *mut bool);
    fn napi_get_and_clear_last_exception(env: napi_env, result: *mut napi_value);
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(module_name: *const u16) -> *mut c_void;
    fn GetModuleHandleExW(flags: u32, module_name: *const u16, module: *mut *mut c_void) -> i32;
    fn GetProcAddress(module: *mut c_void, proc_name: *const c_char) -> *mut c_void;
}

/// `GET_MODULE_HANDLE_EX_FLAG_PIN`.
#[cfg(windows)]
const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`.
#[cfg(windows)]
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

/// Keeps this DLL loaded until the process ends, so that a Worker that
/// loaded it can end without unloading code that another thread runs.
/// Returns whether the pin worked.
#[cfg(windows)]
#[must_use]
pub fn pin_own_image() -> bool {
    let mut module = std::ptr::null_mut();
    let address: fn() -> bool = pin_own_image;
    // SAFETY: with FROM_ADDRESS the name is an address inside this DLL, and
    // `module` is valid for one write.
    let pinned = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            (address as *const ()).cast(),
            &raw mut module,
        )
    };
    pinned != 0
}

/// `Dl_info` of `<dlfcn.h>`.
#[cfg(target_os = "macos")]
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "the fields keep the names of `Dl_info`"
)]
struct DlInfo {
    dli_fname: *const c_char,
    dli_fbase: *mut c_void,
    dli_sname: *const c_char,
    dli_saddr: *mut c_void,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn dladdr(address: *const c_void, info: *mut DlInfo) -> i32;
    fn dlopen(path: *const c_char, mode: i32) -> *mut c_void;
}

/// `RTLD_NOW` on macOS.
#[cfg(target_os = "macos")]
const RTLD_NOW: i32 = 0x2;
/// `RTLD_NOLOAD` on macOS.
#[cfg(target_os = "macos")]
const RTLD_NOLOAD: i32 = 0x10;
/// `RTLD_NODELETE` on macOS.
#[cfg(target_os = "macos")]
const RTLD_NODELETE: i32 = 0x80;

/// Keeps this image loaded until the process ends: it opens itself once
/// more, already loaded and never to be deleted, and never closes that
/// handle. Returns whether the pin worked.
#[cfg(target_os = "macos")]
#[must_use]
pub fn pin_own_image() -> bool {
    let mut info = DlInfo {
        dli_fname: std::ptr::null(),
        dli_fbase: std::ptr::null_mut(),
        dli_sname: std::ptr::null(),
        dli_saddr: std::ptr::null_mut(),
    };
    let address: fn() -> bool = pin_own_image;
    // SAFETY: the address is inside this image and `info` is valid for one
    // write.
    let found = unsafe { dladdr((address as *const ()).cast(), &raw mut info) };
    if found == 0 || info.dli_fname.is_null() {
        return false;
    }
    // SAFETY: `dli_fname` is the NUL-terminated path of this image, which
    // dyld keeps while the image is loaded, and it is loaded during this
    // call. With RTLD_NOLOAD, dlopen only finds the image that is loaded.
    let handle = unsafe { dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE) };
    !handle.is_null()
}

/// glibc builds link with `-z nodelete`, and closing a library does nothing
/// on musl, so there is nothing to do at run time.
#[cfg(not(any(windows, target_os = "macos")))]
#[must_use]
pub fn pin_own_image() -> bool {
    true
}
