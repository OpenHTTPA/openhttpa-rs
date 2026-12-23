// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! NVIDIA GPU quote verifier, backed by the NVIDIA Remote Attestation Service
//! (NRAS).
//!
//! NRAS checks the GPU's signature, its certificate chain and its measurements
//! against NVIDIA's reference values, then returns a signed result. This module
//! checks that result and that it belongs to this session.
//!
//! A GPU quote says nothing about the software on the host, so it only counts
//! next to a CPU TEE quote. `openhttpa_core::handshake::check_quote_types`
//! enforces that.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode_header};
use openhttpa_proto::QuoteType;
use openhttpa_tee::evidence::{NvidiaGpuEvidenceList, nvidia_gpu_nonce};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::verifier::{EatClaims, QuoteVerifier, VerificationError, VerificationResult};

const NRAS: &str = "https://nras.attestation.nvidia.com";
/// Older claim sets can't express the results of current H100 firmware.
const CLAIMS_VERSION: &str = "4.0";
const CLOCK_SKEW_SECS: u64 = 60;

/// Verifies `nvidia_gpu` quotes with NVIDIA's attestation service.
///
/// Needs outbound HTTPS to `nras.attestation.nvidia.com` for every handshake.
pub struct NvidiaRemoteVerifier {
    client: Client,
}

/// `[["JWT", <overall token>], {"GPU-0": <token>, ...}]`
#[derive(Deserialize)]
struct NrasResponse((String, String), BTreeMap<String, String>);

#[derive(Deserialize)]
struct OverallClaims {
    exp: u64,
    nbf: u64,
    eat_nonce: String,
    #[serde(rename = "x-nvidia-overall-att-result")]
    passed: bool,
    /// Device name to `["DIGEST", ["SHA-256", <hex>]]`.
    submods: BTreeMap<String, (String, (String, String))>,
}

#[derive(Deserialize)]
struct DeviceClaims {
    eat_nonce: String,
    measres: Option<String>,
    secboot: Option<bool>,
    dbgstat: Option<String>,
    hwmodel: Option<String>,
    ueid: Option<String>,
    #[serde(rename = "x-nvidia-gpu-driver-version")]
    driver: Option<String>,
    #[serde(rename = "x-nvidia-gpu-vbios-version")]
    vbios: Option<String>,
}

fn malformed(what: &str) -> VerificationError {
    VerificationError::Malformed(format!("NVIDIA attestation result: {what}"))
}

fn refused(why: impl std::fmt::Display) -> VerificationError {
    VerificationError::PolicyViolation(format!("NVIDIA GPU: {why}"))
}

/// Check an NRAS answer for `devices` GPUs that signed `nonce`.
fn check_response(
    body: &[u8],
    keys: &JwkSet,
    nonce: &[u8; 32],
    devices: usize,
    now: u64,
) -> Result<VerificationResult, VerificationError> {
    let NrasResponse((format, token), device_tokens) =
        serde_json::from_slice(body).map_err(|_| malformed("unexpected format"))?;
    if format != "JWT" {
        return Err(malformed("not a JWT"));
    }
    let kid = decode_header(&token)
        .ok()
        .and_then(|h| h.kid)
        .ok_or_else(|| malformed("no key id"))?;
    let key = keys.find(&kid).ok_or(VerificationError::SignatureInvalid)?;
    let key = DecodingKey::from_jwk(key).map_err(|_| malformed("unusable key"))?;
    let mut validation = Validation::new(Algorithm::ES384);
    validation.set_issuer(&[NRAS]);
    validation.set_required_spec_claims(&["iss"]);
    // Checked below against `now`.
    validation.validate_exp = false;
    let overall = jsonwebtoken::decode::<OverallClaims>(&token, &key, &validation)
        .map_err(|_| VerificationError::SignatureInvalid)?
        .claims;

    if now >= overall.exp || overall.nbf > now + CLOCK_SKEW_SECS {
        return Err(refused("result is not valid at this time"));
    }
    let nonce = hex::encode(nonce);
    if overall.eat_nonce != nonce {
        return Err(refused("result is for another session"));
    }
    if !overall.passed {
        return Err(refused("NVIDIA rejected the evidence"));
    }
    if devices == 0 || overall.submods.len() != devices || device_tokens.len() != devices {
        return Err(refused("result covers a different number of GPUs"));
    }

    let mut results = Vec::with_capacity(devices);
    for (name, (_, (algorithm, digest))) in &overall.submods {
        let token = device_tokens
            .get(name)
            .ok_or_else(|| malformed("missing device result"))?;
        // The signed token vouches for this one through its digest.
        if algorithm != "SHA-256" || *digest != hex::encode(Sha256::digest(token)) {
            return Err(VerificationError::SignatureInvalid);
        }
        let claims: DeviceClaims = token
            .split('.')
            .nth(1)
            .and_then(|payload| Base64UrlUnpadded::decode_vec(payload).ok())
            .and_then(|json| serde_json::from_slice(&json).ok())
            .ok_or_else(|| malformed("unreadable device result"))?;
        if claims.eat_nonce != nonce {
            return Err(refused("device result is for another session"));
        }
        if claims.measres.as_deref() != Some("success") {
            return Err(refused(
                "measurements don't match NVIDIA's reference values",
            ));
        }
        if claims.secboot != Some(true) || claims.dbgstat.as_deref() != Some("disabled") {
            return Err(refused("secure boot is off or debugging is on"));
        }
        results.push(VerificationResult {
            claims: EatClaims {
                ueid: claims.ueid.map(String::into_bytes),
                hwmodel: claims.hwmodel,
                hwversion: Some(format!(
                    "driver {}, vbios {}",
                    claims.driver.as_deref().unwrap_or("unknown"),
                    claims.vbios.as_deref().unwrap_or("unknown"),
                )),
                oemid: Some("NVIDIA".to_owned()),
                dbgstat: Some(0),
                exp: Some(overall.exp),
                tee_class: Some(openhttpa_proto::TeeClass::NvidiaGpu),
                ..Default::default()
            },
            tcb_status: "UpToDate".to_owned(),
            ..Default::default()
        });
    }
    let mut first = results.remove(0);
    first.secondary = results;
    Ok(first)
}

impl NvidiaRemoteVerifier {
    /// Create a verifier.
    ///
    /// # Panics
    ///
    /// Panics if the HTTP client can't be built, for example without usable TLS roots.
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: Client::builder()
                .https_only(true)
                .timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client"),
        }
    }

    async fn fetch(&self, request: reqwest::RequestBuilder) -> Result<Vec<u8>, VerificationError> {
        let response = request
            .send()
            .await
            .map_err(|e| VerificationError::NetworkError(e.to_string()))?;
        if !response.status().is_success() {
            return Err(VerificationError::ServiceError(format!(
                "NVIDIA attestation service returned {}",
                response.status()
            )));
        }
        let body = response
            .bytes()
            .await
            .map_err(|e| VerificationError::NetworkError(e.to_string()))?;
        Ok(body.to_vec())
    }
}

impl Default for NvidiaRemoteVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl QuoteVerifier for NvidiaRemoteVerifier {
    fn verify<'a>(
        &'a self,
        quote: &'a openhttpa_proto::AttestQuote,
        report_data: &'a [u8; 64],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<VerificationResult, VerificationError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if quote.quote_type != QuoteType::NvidiaGpu {
                return Err(refused("not an nvidia_gpu quote"));
            }
            let list: NvidiaGpuEvidenceList = serde_json::from_slice(&quote.raw)
                .map_err(|_| VerificationError::Malformed("NVIDIA GPU evidence".to_owned()))?;
            let nonce = nvidia_gpu_nonce(report_data);
            let body =
                self.fetch(self.client.post(format!("{NRAS}/v4/attest/gpu")).json(
                    &serde_json::json!({
                        "nonce": hex::encode(nonce),
                        "arch": list.arch,
                        "evidence_list": list.evidence_list,
                        "claims_version": CLAIMS_VERSION,
                    }),
                ))
                .await?;
            // NRAS adds signing keys all the time, so a cached key set goes stale at once.
            let keys = self
                .fetch(self.client.get(format!("{NRAS}/.well-known/jwks.json")))
                .await?;
            let keys: JwkSet =
                serde_json::from_slice(&keys).map_err(|_| malformed("unreadable key set"))?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| refused("system clock is before 1970"))?
                .as_secs();
            check_response(&body, &keys, &nonce, list.evidence_list.len(), now)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two real NRAS answers for an H100 on GCP, recorded 2026-12-23, with the
    /// keys that signed them. NRAS rejected the second: its nonce was wrong.
    struct Recorded {
        body: serde_json::Value,
        nonce: [u8; 32],
        time: u64,
        keys: JwkSet,
    }

    fn recorded(name: &str) -> Recorded {
        let all: serde_json::Value =
            serde_json::from_slice(include_bytes!("../fixtures/nras-h100.json")).unwrap();
        let nonce = hex::decode(all[name]["nonce"].as_str().unwrap()).unwrap();
        Recorded {
            body: all[name]["body"].clone(),
            nonce: nonce.try_into().unwrap(),
            time: all[name]["time"].as_u64().unwrap(),
            keys: serde_json::from_value(all["keys"].clone()).unwrap(),
        }
    }

    impl Recorded {
        fn check(&self, devices: usize) -> Result<VerificationResult, VerificationError> {
            let body = serde_json::to_vec(&self.body).unwrap();
            check_response(&body, &self.keys, &self.nonce, devices, self.time)
        }
    }

    #[test]
    fn accepts_a_genuine_result_only_for_its_session_time_and_gpu_count() {
        let mut r = recorded("accepted");
        let claims = r.check(1).unwrap().claims;
        assert_eq!(claims.hwmodel.as_deref(), Some("GH100"));

        assert!(r.check(0).is_err());
        assert!(r.check(2).is_err());
        r.time += 86_400;
        assert!(r.check(1).is_err());
        r.time -= 2 * 86_400;
        assert!(r.check(1).is_err());

        let mut r = recorded("accepted");
        r.nonce[0] ^= 1;
        assert!(r.check(1).is_err());
    }

    #[test]
    fn refuses_a_result_nvidia_did_not_sign() {
        let mut r = recorded("accepted");
        r.keys.keys.clear();
        assert!(matches!(
            r.check(1),
            Err(VerificationError::SignatureInvalid)
        ));

        // Swap in the other answer's claims under this answer's signature.
        let mut r = recorded("accepted");
        let other = recorded("rejected");
        let part = |v: &serde_json::Value, i| {
            let token = v[0][1].as_str().unwrap().to_owned();
            token.split('.').nth(i).unwrap().to_owned()
        };
        let forged = [part(&r.body, 0), part(&other.body, 1), part(&r.body, 2)].join(".");
        r.body[0][1] = forged.into();
        assert!(matches!(
            r.check(1),
            Err(VerificationError::SignatureInvalid)
        ));

        // The device token is only covered by its digest.
        let mut r = recorded("accepted");
        r.body[1]["GPU-0"] = other.body[1]["GPU-0"].clone();
        assert!(matches!(
            r.check(1),
            Err(VerificationError::SignatureInvalid)
        ));
    }

    #[test]
    fn refuses_evidence_nvidia_rejected() {
        let error = recorded("rejected").check(1).unwrap_err().to_string();
        assert!(error.contains("rejected the evidence"), "{error}");
    }
}
