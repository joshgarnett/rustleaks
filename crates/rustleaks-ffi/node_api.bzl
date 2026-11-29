"""The Node-API functions that `src/node/sys.rs` declares.

The macOS link of the Node addon leaves exactly these undefined, for the
Node process to provide. A unit test of the crate checks that this list and
the declarations in `sys.rs` name the same functions.
"""

NODE_API_FUNCTIONS = [
    "napi_check_object_type_tag",
    "napi_create_array_with_length",
    "napi_create_arraybuffer",
    "napi_create_async_work",
    "napi_create_double",
    "napi_create_external",
    "napi_create_object",
    "napi_create_promise",
    "napi_create_string_utf8",
    "napi_define_properties",
    "napi_delete_async_work",
    "napi_get_and_clear_last_exception",
    "napi_get_array_length",
    "napi_get_cb_info",
    "napi_get_element",
    "napi_get_typedarray_info",
    "napi_get_undefined",
    "napi_get_value_double",
    "napi_get_value_external",
    "napi_get_value_string_utf8",
    "napi_is_array",
    "napi_is_arraybuffer",
    "napi_is_detached_arraybuffer",
    "napi_is_exception_pending",
    "napi_queue_async_work",
    "napi_reject_deferred",
    "napi_resolve_deferred",
    "napi_set_element",
    "napi_set_named_property",
    "napi_throw",
    "napi_type_tag_object",
    "napi_typeof",
]
