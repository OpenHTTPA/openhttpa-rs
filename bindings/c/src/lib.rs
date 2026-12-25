// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! C FFI bindings for `OpenHTTPA`.
//!
//! All exported functions are `extern "C"` and use primitive / pointer types
//! only.  Caller is responsible for freeing returned buffers with
//! [`openhttpa_free_string`].

#![allow(unsafe_code)] // intentional: C FFI
#![deny(warnings)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use tokio::runtime::Runtime;

use openhttpa_client::OpenHttpaClient;
use openhttpa_core::handshake::AtHsExecutor;
use openhttpa_llm::{ChatMessage, Role};
use openhttpa_server::AtbRegistry;
use openhttpa_server::json_handshake::JsonHandshake;

pub struct OpenHttpaCtx {
    pub rt: Runtime,
    pub registry: AtbRegistry,
    pub executor: AtHsExecutor,
    pub tee: std::sync::Arc<dyn openhttpa_tee::TeeProvider>,
}

#[unsafe(no_mangle)]
pub extern "C" fn openhttpa_ctx_new() -> *mut OpenHttpaCtx {
    std::panic::catch_unwind(|| {
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        else {
            return std::ptr::null_mut();
        };
        let registry = AtbRegistry::new();
        let executor = AtHsExecutor::with_config(vec![], vec![], true, false);
        let Ok(tee) =
            openhttpa_tee::detect_best_provider(&openhttpa_tee::provider::TeeConfig::default())
        else {
            return std::ptr::null_mut();
        };
        let ctx = Box::new(OpenHttpaCtx {
            rt,
            registry,
            executor,
            tee,
        });
        Box::into_raw(ctx)
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Free an `OpenHttpaCtx`.
///
/// # Safety
///
/// The `ctx` must have been returned by `openhttpa_ctx_new` and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_ctx_free(ctx: *mut OpenHttpaCtx) {
    if !ctx.is_null() {
        unsafe { drop(Box::from_raw(ctx)) };
    }
}

// ─── Utilities ────────────────────────────────────────────────────────────────

#[unsafe(no_mangle)]
pub extern "C" fn openhttpa_version() -> *mut c_char {
    let ver = env!("CARGO_PKG_VERSION");
    CString::new(ver)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Parse a string into a canonical ATB-ID.
///
/// # Safety
///
/// The `atb_id` pointer must be a valid, null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_parse_atb_id(atb_id: *const c_char) -> *mut c_char {
    if atb_id.is_null() {
        return std::ptr::null_mut();
    }
    let s = unsafe { CStr::from_ptr(atb_id) }.to_str().unwrap_or("");
    match s.parse::<uuid::Uuid>() {
        Ok(u) => CString::new(u.as_hyphenated().to_string())
            .map(CString::into_raw)
            .unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

// ─── Protocol ─────────────────────────────────────────────────────────────────

/// Perform a full `OpenHTTPA` attestation handshake.
///
/// # Safety
///
/// The `server_uri` pointer must be a valid, null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_attest_handshake(
    ctx: *mut OpenHttpaCtx,
    server_uri: *const c_char,
) -> *mut c_char {
    if ctx.is_null() || server_uri.is_null() {
        return std::ptr::null_mut();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let uri_str = unsafe { CStr::from_ptr(server_uri) }.to_str().unwrap_or("");
        let uri: http::Uri = match uri_str.parse() {
            Ok(u) => u,
            Err(_) => return std::ptr::null_mut(),
        };
        let Ok(client) = OpenHttpaClient::builder()
            .server_uri(uri)
            .require_preflight(true)
            .try_build()
        else {
            return std::ptr::null_mut();
        };
        let ctx_ref = unsafe { &*ctx };
        match ctx_ref.rt.block_on(client.attest_handshake()) {
            Ok(session) => {
                let id = session.state().id.to_string();
                CString::new(id)
                    .map(CString::into_raw)
                    .unwrap_or(std::ptr::null_mut())
            }
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Send a confidential chat message to an LLM via `OpenHTTPA`.
///
/// # Safety
///
/// All input pointers must be valid, null-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_confidential_chat(
    ctx: *mut OpenHttpaCtx,
    server_uri: *const c_char,
    model: *const c_char,
    messages_json: *const c_char,
) -> *mut c_char {
    if ctx.is_null() || server_uri.is_null() || model.is_null() || messages_json.is_null() {
        return std::ptr::null_mut();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let uri_str = unsafe { CStr::from_ptr(server_uri) }.to_str().unwrap_or("");
        let model_str = unsafe { CStr::from_ptr(model) }
            .to_str()
            .unwrap_or("llama3");
        let msgs_str = unsafe { CStr::from_ptr(messages_json) }
            .to_str()
            .unwrap_or("[]");

        let uri: http::Uri = match uri_str.parse() {
            Ok(u) => u,
            Err(_) => return std::ptr::null_mut(),
        };

        let raw_msgs: Vec<(String, String)> = match serde_json::from_str(msgs_str) {
            Ok(v) => v,
            Err(_) => return std::ptr::null_mut(),
        };

        let msgs: Vec<ChatMessage> = raw_msgs
            .into_iter()
            .map(|(role, content)| ChatMessage {
                role: match role.as_str() {
                    "system" => Role::System,
                    "assistant" => Role::Assistant,
                    _ => Role::User,
                },
                content,
            })
            .collect();

        let ctx_ref = unsafe { &*ctx };
        let result = ctx_ref.rt.block_on(async {
            openhttpa_llm::client::ConfidentialLlmClientBuilder::default()
                .server_uri(uri)
                .model(model_str)
                .build()
                .await?
                .chat(&msgs)
                .await
        });

        match result {
            Ok(reply) => CString::new(reply)
                .map(CString::into_raw)
                .unwrap_or(std::ptr::null_mut()),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

// ─── Server ───────────────────────────────────────────────────────────────────

/// Handle a server-side `OpenHTTPA` handshake request.
///
/// Takes and returns the JSON of `openhttpa_server::json_handshake`, evidence
/// included. Returns null if the handshake fails.
///
/// # Safety
///
/// The `request_json` pointer must be a valid, null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_server_handshake(
    ctx: *mut OpenHttpaCtx,
    request_json: *const c_char,
) -> *mut c_char {
    if ctx.is_null() || request_json.is_null() {
        return std::ptr::null_mut();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let req_str = unsafe { CStr::from_ptr(request_json) }
            .to_str()
            .unwrap_or("");

        let Ok(request) = serde_json::from_str(req_str) else {
            return std::ptr::null_mut();
        };
        let ctx = unsafe { &*ctx };
        let handshake = JsonHandshake {
            executor: &ctx.executor,
            registry: &ctx.registry,
            tee: &*ctx.tee,
            verifier: None,
            identity_key: None,
            ttl: std::time::Duration::from_secs(3600),
        };
        ctx.rt
            .block_on(handshake.answer(&request))
            .ok()
            .and_then(|response| serde_json::to_string(&response).ok())
            .and_then(|json| CString::new(json).ok())
            .map_or(std::ptr::null_mut(), CString::into_raw)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Check and decrypt a server-side `OpenHTTPA` trusted request.
///
/// `method`, `target` (path and query), `authority` (the `Host` header) and
/// `headers_json` (an object of header names and values) are those of the request
/// as it was received. Together with the `Attest-Ticket` header they prove that
/// the client sent this body to this resource, once.
///
/// Returns the hex plaintext and stores the request number, which
/// [`openhttpa_server_encrypt`] needs, in `request_out`. Returns null if the
/// request is not authentic or was seen before.
///
/// # Safety
///
/// `ctx` must come from [`openhttpa_ctx_new`], `request_out` must be valid for
/// writes, and all strings must be valid and null-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_server_decrypt(
    ctx: *mut OpenHttpaCtx,
    atb_id_str: *const c_char,
    method: *const c_char,
    target: *const c_char,
    authority: *const c_char,
    headers_json: *const c_char,
    ciphertext_hex: *const c_char,
    request_out: *mut u64,
) -> *mut c_char {
    let strings = [
        atb_id_str,
        method,
        target,
        authority,
        headers_json,
        ciphertext_hex,
    ];
    if ctx.is_null() || request_out.is_null() || strings.iter().any(|s| s.is_null()) {
        return std::ptr::null_mut();
    }
    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let text = |p: *const c_char| unsafe { CStr::from_ptr(p) }.to_str().ok();
        let session = unsafe { &*ctx }
            .registry
            .get(&text(atb_id_str)?.parse().ok()?)?;
        let target: http::uri::PathAndQuery = text(target)?.parse().ok()?;
        let headers: std::collections::HashMap<String, String> =
            serde_json::from_str(text(headers_json)?).ok()?;
        let mut map = http::HeaderMap::new();
        for (k, v) in headers {
            let name: http::HeaderName = k.parse().ok()?;
            map.insert(name, v.parse().ok()?);
        }
        let ciphertext = hex::decode(text(ciphertext_hex)?).ok()?;

        let request = session
            .accept_ticket(
                text(method)?,
                target.path(),
                target.query(),
                text(authority)?,
                &map,
            )
            .ok()?;
        let plaintext = session.open_request(request, ciphertext).ok()?;
        Some((request, CString::new(hex::encode(plaintext)).ok()?))
    }));
    let Ok(Some((request, plaintext))) = opened else {
        return std::ptr::null_mut();
    };
    unsafe { request_out.write(request) };
    plaintext.into_raw()
}

/// Encrypt the response to a trusted request.
///
/// `request` is the number [`openhttpa_server_decrypt`] stored for that request.
/// Returns the JSON body to send, or null on error.
///
/// # Safety
///
/// `ctx` must come from [`openhttpa_ctx_new`], and both strings must be valid and
/// null-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_server_encrypt(
    ctx: *mut OpenHttpaCtx,
    atb_id_str: *const c_char,
    request: u64,
    plaintext_hex: *const c_char,
) -> *mut c_char {
    if ctx.is_null() || atb_id_str.is_null() || plaintext_hex.is_null() {
        return std::ptr::null_mut();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let text = |p: *const c_char| unsafe { CStr::from_ptr(p) }.to_str().ok();
        let session = unsafe { &*ctx }
            .registry
            .get(&text(atb_id_str)?.parse().ok()?)?;
        let plaintext = hex::decode(text(plaintext_hex)?).ok()?;
        let (nonce, ciphertext) = session.seal_response(request, &plaintext).ok()?;
        let body = serde_json::json!({
            "nonce": nonce,
            "ciphertext": hex::encode(ciphertext),
        });
        CString::new(body.to_string()).ok()
    }))
    .ok()
    .flatten()
    .map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Free a string returned by any of the `openhttpa_*` functions.
///
/// # Safety
///
/// The `ptr` must have been returned by an `openhttpa_*` function and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openhttpa_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openhttpa_core::session::{AttestSession, ReplayStrategy};
    use openhttpa_proto::{CipherSuite, ProtocolVersion};
    use std::ffi::CString;

    #[test]
    fn version_is_non_empty() {
        let ptr = openhttpa_version();
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr).to_str().unwrap() };
        assert!(!s.is_empty());
        unsafe { openhttpa_free_string(ptr) };
    }

    #[test]
    #[cfg_attr(
        not(debug_assertions),
        ignore = "release builds refuse simulated hardware"
    )]
    fn server_handshake_roundtrip() {
        let ctx = openhttpa_ctx_new();
        let client_random = std::array::from_fn::<u8, 32, _>(|i| (i % 255) as u8);
        let client_challenge = std::array::from_fn::<u8, 48, _>(|i| (i % 255) as u8);
        let client_pair = openhttpa_crypto::key_exchange::HybridKemPair::generate().unwrap();
        let client_pub = client_pair.public_key_share();

        let client_req = serde_json::json!({
            "client_random": hex::encode(client_random),
            "client_challenge": hex::encode(client_challenge),
            "ecdhe_public": hex::encode(client_pub.ecdhe_public),
            "mlkem_public": hex::encode(client_pub.mlkem_public),
        });

        let c_client_json = CString::new(client_req.to_string()).unwrap();
        let server_json_ptr = unsafe { openhttpa_server_handshake(ctx, c_client_json.as_ptr()) };
        assert!(!server_json_ptr.is_null());

        let server_json = unsafe { CStr::from_ptr(server_json_ptr).to_str().unwrap().to_owned() };
        unsafe { openhttpa_free_string(server_json_ptr) };

        let server_resp: serde_json::Value = serde_json::from_str(&server_json).unwrap();
        assert!(server_resp.get("base_id").is_some());
        unsafe { openhttpa_ctx_free(ctx) };
    }

    #[test]
    #[cfg_attr(
        not(debug_assertions),
        ignore = "release builds refuse simulated hardware"
    )]
    fn server_decrypt_encrypt_roundtrip() {
        let ctx = openhttpa_ctx_new(); // 1. Handshake
        let client_random = std::array::from_fn::<u8, 32, _>(|i| (i % 255) as u8);
        let client_challenge = std::array::from_fn::<u8, 48, _>(|i| (i % 255) as u8);
        let client_pair = openhttpa_crypto::key_exchange::HybridKemPair::generate().unwrap();
        let client_pub = client_pair.public_key_share();

        let client_req = serde_json::json!({
            "client_random": hex::encode(client_random),
            "client_challenge": hex::encode(client_challenge),
            "ecdhe_public": hex::encode(client_pub.ecdhe_public.clone()),
            "mlkem_public": hex::encode(client_pub.mlkem_public.clone()),
        });

        let server_json_ptr = unsafe {
            openhttpa_server_handshake(ctx, CString::new(client_req.to_string()).unwrap().as_ptr())
        };
        let server_json_str = unsafe { CStr::from_ptr(server_json_ptr).to_str().unwrap() };
        let server_resp: serde_json::Value = serde_json::from_str(server_json_str).unwrap();
        let base_id = server_resp["base_id"].as_str().unwrap().to_owned();
        let server_ecdhe =
            hex::decode(server_resp["server_ecdhe_public"].as_str().unwrap()).unwrap();
        let server_ct = hex::decode(server_resp["mlkem_ciphertext"].as_str().unwrap()).unwrap();
        let transcript_hash =
            hex::decode(server_resp["transcript_hash"].as_str().unwrap()).unwrap();
        unsafe { openhttpa_free_string(server_json_ptr) };

        // 2. Client-side key derivation (simulated)
        let server_ks = openhttpa_crypto::key_exchange::KeyShare {
            ecdhe_public: server_ecdhe,
            mlkem_public: vec![],
        };
        let ss = client_pair.client_combine(&server_ks, &server_ct).unwrap();
        let keys =
            openhttpa_crypto::hkdf::SessionKeys::derive(ss.as_bytes(), &transcript_hash).unwrap();

        let client = AttestSession::new(
            base_id.parse().unwrap(),
            CipherSuite::X25519MlKem768Aes256GcmSha384,
            ProtocolVersion::V2,
            keys,
            std::time::Instant::now() + std::time::Duration::from_secs(60),
            ReplayStrategy::default(),
            None,
        );

        // 3. Client request
        let mut headers = http::HeaderMap::new();
        let (request, data) = client
            .seal_request("POST", "/a", Some("b=1"), "host", &mut headers, b"hi", None)
            .unwrap();
        let headers: std::collections::HashMap<_, _> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        let headers = CString::new(serde_json::to_string(&headers).unwrap()).unwrap();
        let c_id = CString::new(base_id).unwrap();
        let c_cipher = CString::new(hex::encode(data)).unwrap();

        // 4. Server decrypt: only for the resource the client named, and once.
        let mut got = 0;
        let mut decrypt = |target: &str| {
            let target = CString::new(target).unwrap();
            let p = unsafe {
                openhttpa_server_decrypt(
                    ctx,
                    c_id.as_ptr(),
                    c"POST".as_ptr(),
                    target.as_ptr(),
                    c"host".as_ptr(),
                    headers.as_ptr(),
                    c_cipher.as_ptr(),
                    &mut got,
                )
            };
            (!p.is_null()).then(|| {
                let plain = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
                unsafe { openhttpa_free_string(p) };
                hex::decode(plain).unwrap()
            })
        };
        assert_eq!(decrypt("/other?b=1"), None);
        assert_eq!(decrypt("/a?b=2"), None);
        assert_eq!(decrypt("/a?b=1").unwrap(), b"hi");
        assert_eq!(decrypt("/a?b=1"), None);
        assert_eq!(got, request);

        // 5. Server encrypt: opens as the response to this request only.
        let c_reply = CString::new(hex::encode(b"bye")).unwrap();
        let p = unsafe { openhttpa_server_encrypt(ctx, c_id.as_ptr(), got, c_reply.as_ptr()) };
        let reply: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(p) }.to_str().unwrap()).unwrap();
        unsafe { openhttpa_free_string(p) };
        let nonce = reply["nonce"].as_u64().unwrap();
        let ct = hex::decode(reply["ciphertext"].as_str().unwrap()).unwrap();
        assert!(client.open_response(got + 1, nonce, ct.clone()).is_err());
        assert_eq!(client.open_response(got, nonce, ct).unwrap(), b"bye");
        unsafe { openhttpa_ctx_free(ctx) };
    }
}
