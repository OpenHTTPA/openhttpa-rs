// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

//! Nginx content handler that answers `OpenHTTPA` handshakes on
//! `POST /api/attest`.
//!
//! It does not open sealed requests: Nginx would have to hand the plaintext to
//! an upstream. Terminate sessions in `openhttpa-ingress`, the Caddy module or
//! the application instead, and let Nginx pass their traffic through.

use std::sync::{Arc, LazyLock};

use ngx::core::Buffer as _;
use ngx::ffi;
use ngx::http::{HTTPStatus, Request};
use openhttpa_core::handshake::AtHsExecutor;
use openhttpa_server::AtbRegistry;
use openhttpa_server::json_handshake::{JsonHandshake, JsonHandshakeError};
use tokio::runtime::Runtime;

static REGISTRY: LazyLock<AtbRegistry> = LazyLock::new(|| AtbRegistry::with_capacity(10_000));
/// Strict attestation, no debug TEEs.
static EXECUTOR: LazyLock<AtHsExecutor> =
    LazyLock::new(|| AtHsExecutor::with_config(vec![], vec![], true, false));
static TOKIO: LazyLock<Option<Runtime>> = LazyLock::new(|| Runtime::new().ok());
static TEE: LazyLock<Option<Arc<dyn openhttpa_tee::TeeProvider>>> = LazyLock::new(|| {
    openhttpa_tee::detect_best_provider(&openhttpa_tee::TeeConfig::default()).ok()
});

// Handler function
extern "C" fn openhttpa_handler(r: *mut ffi::ngx_http_request_t) -> ffi::ngx_int_t {
    let method = unsafe { (*r).method };
    if method != ffi::NGX_HTTP_POST as usize {
        return ffi::NGX_DECLINED as ffi::ngx_int_t;
    }

    let uri = unsafe { (*r).uri.to_str().unwrap_or_default() };
    if uri != "/api/attest" {
        return ffi::NGX_DECLINED as ffi::ngx_int_t;
    }

    unsafe {
        let rc = ffi::ngx_http_read_client_request_body(r, Some(openhttpa_handshake_body_handler));
        if rc >= ffi::NGX_HTTP_SPECIAL_RESPONSE as ffi::ngx_int_t {
            return rc;
        }
    }

    ffi::NGX_DONE as ffi::ngx_int_t
}

/// Runs on the event loop once the body is there. Nginx requests may only be
/// used from that thread, so the handshake is done right here.
extern "C" fn openhttpa_handshake_body_handler(r: *mut ffi::ngx_http_request_t) {
    let answer = match unsafe { read_request_body(r) } {
        Some(body) => std::panic::catch_unwind(|| handshake(&body))
            .unwrap_or(Err(HTTPStatus::INTERNAL_SERVER_ERROR)),
        None => Err(HTTPStatus::BAD_REQUEST),
    };
    let rc = match answer {
        Ok(json) => unsafe { send_json(r, &json) },
        Err(status) => status.0 as ffi::ngx_int_t,
    };
    unsafe { ffi::ngx_http_finalize_request(r, rc) };
}

fn handshake(body: &[u8]) -> Result<String, HTTPStatus> {
    let body = serde_json::from_slice(body).map_err(|_| HTTPStatus::BAD_REQUEST)?;
    let (Some(runtime), Some(tee)) = (TOKIO.as_ref(), TEE.as_ref()) else {
        eprintln!("[OpenHTTPA] no TEE available");
        return Err(HTTPStatus::SERVICE_UNAVAILABLE);
    };
    let handshake = JsonHandshake {
        executor: &EXECUTOR,
        registry: &REGISTRY,
        tee: &**tee,
        verifier: None,
        identity_key: None,
        ttl: std::time::Duration::from_secs(3600),
    };
    let response = runtime.block_on(handshake.answer(&body)).map_err(|e| {
        eprintln!("[OpenHTTPA] handshake failed: {e}");
        match e {
            JsonHandshakeError::Invalid(_) => HTTPStatus::BAD_REQUEST,
            JsonHandshakeError::Handshake(_) => HTTPStatus::FORBIDDEN,
            JsonHandshakeError::Busy => HTTPStatus::SERVICE_UNAVAILABLE,
        }
    })?;
    serde_json::to_string(&response).map_err(|_| HTTPStatus::INTERNAL_SERVER_ERROR)
}

/// # Safety
/// `r` must be a live request, on the event loop's thread.
unsafe fn send_json(r: *mut ffi::ngx_http_request_t, json: &str) -> ffi::ngx_int_t {
    let request = unsafe { Request::from_ngx_http_request(r) };
    let Some(mut buffer) = request.pool().create_buffer_from_str(json) else {
        return HTTPStatus::INTERNAL_SERVER_ERROR.0 as ffi::ngx_int_t;
    };
    buffer.set_last_buf(true);
    buffer.set_last_in_chain(true);
    request.set_status(HTTPStatus::OK);
    request.set_content_length_n(json.len());
    let _ = request.add_header_out("Content-Type", "application/json");
    let rc = request.send_header();
    if rc != ngx::core::Status::NGX_OK || request.header_only() {
        return rc.0;
    }
    let mut chain = ffi::ngx_chain_t {
        buf: buffer.as_ngx_buf_mut(),
        next: std::ptr::null_mut(),
    };
    request.output_filter(&mut chain).0
}

const MAX_NGINX_BODY_BYTES: usize = 1024 * 1024; // 1 MiB cap for handshake bodies

unsafe fn read_request_body(r: *mut ffi::ngx_http_request_t) -> Option<Vec<u8>> {
    unsafe {
        if r.is_null() {
            return None;
        }
        let rb = (*r).request_body;
        if rb.is_null() || (*rb).bufs.is_null() {
            return None;
        }
        let mut body = Vec::new();
        let mut chain = (*rb).bufs;
        while !chain.is_null() {
            let buf = (*chain).buf;
            if buf.is_null() {
                return None;
            }
            let pos = (*buf).pos;
            let last = (*buf).last;
            if pos.is_null() || last.is_null() || (last as usize) < (pos as usize) {
                return None;
            }
            let chunk_len = (last as usize) - (pos as usize);
            if body.len().saturating_add(chunk_len) > MAX_NGINX_BODY_BYTES {
                return None;
            }
            let data = std::slice::from_raw_parts(pos, chunk_len);
            body.extend_from_slice(data);
            chain = (*chain).next;
        }
        Some(body)
    }
}

unsafe extern "C" fn openhttpa_set(
    cf: *mut ffi::ngx_conf_t,
    _cmd: *mut ffi::ngx_command_t,
    _conf: *mut std::ffi::c_void,
) -> *mut std::os::raw::c_char {
    unsafe {
        // Direct pointer access to bypass missing FFI macros
        let ctx = (*cf).ctx as *mut ffi::ngx_http_conf_ctx_t;
        let clcf = (*(*ctx).loc_conf.add(ffi::ngx_http_core_module.ctx_index))
            as *mut ffi::ngx_http_core_loc_conf_t;
        (*clcf).handler = Some(openhttpa_handler);
    }
    std::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub static mut openhttpa_commands: [ffi::ngx_command_t; 2] = [
    ffi::ngx_command_t {
        name: ffi::ngx_str_t {
            len: 9,
            data: c"openhttpa".as_ptr() as *mut u8,
        },
        type_: (ffi::NGX_HTTP_MAIN_CONF
            | ffi::NGX_HTTP_SRV_CONF
            | ffi::NGX_HTTP_LOC_CONF
            | ffi::NGX_CONF_NOARGS) as usize,
        set: Some(openhttpa_set),
        conf: 0,
        offset: 0,
        post: std::ptr::null_mut(),
    },
    ffi::ngx_command_t::empty(),
];

#[unsafe(no_mangle)]
pub static mut openhttpa_module_ctx: ffi::ngx_http_module_t = ffi::ngx_http_module_t {
    preconfiguration: None,
    postconfiguration: None,
    create_main_conf: None,
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: None,
    merge_loc_conf: None,
};

#[unsafe(no_mangle)]
pub static mut openhttpa_module: ffi::ngx_module_t = ffi::ngx_module_t {
    ctx_index: ffi::ngx_uint_t::MAX,
    index: ffi::ngx_uint_t::MAX,
    name: c"ngx_http_openhttpa_module".as_ptr() as *mut std::os::raw::c_char,
    spare0: 0,
    spare1: 0,
    version: ffi::nginx_version as ffi::ngx_uint_t,
    signature: ffi::NGX_RS_MODULE_SIGNATURE.as_ptr() as *const std::os::raw::c_char,
    ctx: &raw mut openhttpa_module_ctx as *mut std::ffi::c_void,
    commands: &raw mut openhttpa_commands as *mut ffi::ngx_command_t,
    type_: ffi::NGX_HTTP_MODULE as ffi::ngx_uint_t,
    init_master: None,
    init_module: None,
    init_process: None,
    init_thread: None,
    exit_thread: None,
    exit_process: None,
    exit_master: None,
    spare_hook0: 0,
    spare_hook1: 0,
    spare_hook2: 0,
    spare_hook3: 0,
    spare_hook4: 0,
    spare_hook5: 0,
    spare_hook6: 0,
    spare_hook7: 0,
};

#[unsafe(no_mangle)]
pub static mut ngx_modules: [*mut ffi::ngx_module_t; 2] = [
    &raw mut openhttpa_module as *mut ffi::ngx_module_t,
    std::ptr::null_mut(),
];

#[unsafe(no_mangle)]
pub static mut ngx_module_names: [*const std::os::raw::c_char; 2] = [
    c"openhttpa_module".as_ptr() as *const std::os::raw::c_char,
    std::ptr::null(),
];

#[unsafe(no_mangle)]
pub static mut ngx_module_order: [*const std::os::raw::c_char; 1] = [std::ptr::null()];
