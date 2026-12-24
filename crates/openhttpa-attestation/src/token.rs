// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Checks shared by the verifiers that delegate to a remote attestation
//! service and get a signed JWT back (Azure Attestation, Intel Trust Authority).
//!
//! The service vouches for the hardware. What the relying party accepts is
//! decided here: the token must be about this session, a non-debug TEE with one
//! of the expected measurements, and an accepted TCB status.

use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode_header};
use openhttpa_proto::{AttestQuote, QuoteFormat, QuoteType, TdxQuoteBundleV1, TeeClass};
use serde_json::Value;

use crate::verifier::{EatClaims, VerificationError, VerificationResult};

const KEYS_TTL: Duration = Duration::from_secs(86400);
/// How soon an unknown key id may trigger another download.
const KEYS_MIN_AGE: Duration = Duration::from_secs(60);

fn refused(why: impl Into<String>) -> VerificationError {
    VerificationError::PolicyViolation(why.into())
}

/// What the relying party accepts.
#[derive(Debug, Clone)]
pub struct TokenPolicy {
    /// Allowed `MRTD` (TDX, 48 bytes) or `MRENCLAVE` (SGX, 32 bytes) values.
    /// Nothing is accepted while this is empty.
    pub measurements: Vec<Vec<u8>>,
    /// Accepted TCB statuses.
    pub tcb_statuses: Vec<String>,
}

impl Default for TokenPolicy {
    fn default() -> Self {
        Self {
            measurements: vec![],
            tcb_statuses: vec!["UpToDate".to_owned()],
        }
    }
}

/// The hardware quote inside an [`AttestQuote`], as the services expect it.
pub struct HardwareQuote {
    pub quote: Vec<u8>,
    /// Set for Azure guests, whose paravisor sits between `REPORTDATA` and us.
    pub hcl_runtime_data: Option<Vec<u8>>,
    pub tee: Tee,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tee {
    Tdx,
    Sgx,
}

/// Extract the hardware quote from `quote`.
///
/// # Errors
/// [`VerificationError::PolicyViolation`] for other TEE types,
/// [`VerificationError::MalformedQuote`] if the envelope can't be parsed.
pub fn hardware_quote(quote: &AttestQuote) -> Result<HardwareQuote, VerificationError> {
    let malformed = |m: String| VerificationError::MalformedQuote(m);
    match (&quote.quote_type, &quote.format) {
        (QuoteType::Tdx, QuoteFormat::TdxBundleV1) => {
            let bundle: TdxQuoteBundleV1 = serde_json::from_slice(&quote.raw)
                .map_err(|e| malformed(format!("invalid tdx_bundle_v1: {e}")))?;
            Ok(HardwareQuote {
                quote: bundle.quote,
                hcl_runtime_data: bundle.hcl_runtime_data,
                tee: Tee::Tdx,
            })
        }
        (QuoteType::Tdx | QuoteType::Sgx, QuoteFormat::Raw) => Ok(HardwareQuote {
            quote: quote.raw.to_vec(),
            hcl_runtime_data: None,
            tee: if quote.quote_type == QuoteType::Tdx {
                Tee::Tdx
            } else {
                Tee::Sgx
            },
        }),
        (t, f) => Err(refused(format!("unsupported quote: {t:?} as {f}"))),
    }
}

/// The claims of a token that this crate relies on, whatever the service calls
/// them. Missing claims are `None` and never pass [`Appraisal::check`].
#[derive(Debug, Default)]
pub struct Appraisal {
    pub report_data: Option<Vec<u8>>,
    pub measurement: Option<Vec<u8>>,
    pub debug: Option<bool>,
    pub tcb_status: Option<String>,
}

/// A hex claim.
#[must_use]
pub fn hex_claim(claims: &Value, name: &str) -> Option<Vec<u8>> {
    hex::decode(claims.get(name)?.as_str()?).ok()
}

/// A flag that services encode as a boolean or as 0/1.
#[must_use]
pub fn flag_claim(claims: &Value, name: &str) -> Option<bool> {
    let v = claims.get(name)?;
    v.as_bool().or_else(|| match v.as_u64()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    })
}

impl Appraisal {
    /// Apply `policy` and bind the token to `expected`, the session's report data.
    ///
    /// # Errors
    /// [`VerificationError::PolicyViolation`] with the first failed check.
    pub fn check(
        self,
        quote: &HardwareQuote,
        expected: &[u8; 64],
        policy: &TokenPolicy,
        service: &str,
    ) -> Result<VerificationResult, VerificationError> {
        let report_data: [u8; 64] = self
            .report_data
            .and_then(|d| d.try_into().ok())
            .ok_or_else(|| refused("token has no usable report data claim"))?;
        if let Some(runtime) = &quote.hcl_runtime_data {
            crate::azure_hcl::verify_azure_hcl_binding(&report_data, runtime, expected)?;
        } else if report_data != *expected {
            return Err(refused("quote is for another session"));
        }
        if self.debug != Some(false) {
            return Err(refused("TEE is debuggable, or the token does not say"));
        }
        let measurement = self
            .measurement
            .ok_or_else(|| refused("token has no measurement claim"))?;
        if !policy.measurements.contains(&measurement) {
            return Err(refused(format!(
                "measurement {} is not in the approved list",
                hex::encode(measurement)
            )));
        }
        let tcb_status = self
            .tcb_status
            .ok_or_else(|| refused("token has no TCB status claim"))?;
        if !policy.tcb_statuses.contains(&tcb_status) {
            return Err(refused(format!("TCB status {tcb_status} is not accepted")));
        }
        let (tee_class, hwmodel) = match quote.tee {
            Tee::Tdx => (TeeClass::IntelTdx, "Intel TDX"),
            Tee::Sgx => (TeeClass::IntelSgx, "Intel SGX"),
        };
        Ok(VerificationResult {
            claims: EatClaims {
                tee_class: Some(tee_class),
                hwmodel: Some(hwmodel.to_owned()),
                hwversion: Some(service.to_owned()),
                oemid: Some("Intel".to_owned()),
                dbgstat: Some(0),
                ..Default::default()
            },
            tcb_status,
            measurement: Some(hex::encode(measurement)),
            ..Default::default()
        })
    }
}

/// The service's token signing keys, downloaded over HTTPS and cached.
pub struct SigningKeys {
    url: String,
    cache: tokio::sync::Mutex<Option<(Instant, JwkSet)>>,
}

impl SigningKeys {
    #[must_use]
    pub fn new(url: String) -> Self {
        Self {
            url,
            cache: tokio::sync::Mutex::new(None),
        }
    }

    async fn key(
        &self,
        client: &reqwest::Client,
        kid: &str,
    ) -> Result<DecodingKey, VerificationError> {
        let mut cache = self.cache.lock().await;
        let usable = cache.as_ref().is_some_and(|(at, keys)| {
            let max = if keys.find(kid).is_some() {
                KEYS_TTL
            } else {
                KEYS_MIN_AGE
            };
            at.elapsed() < max
        });
        if !usable {
            let network = |e: reqwest::Error| VerificationError::NetworkError(e.to_string());
            let resp = client.get(&self.url).send().await.map_err(network)?;
            let keys = resp.error_for_status().map_err(network)?.json();
            *cache = Some((Instant::now(), keys.await.map_err(network)?));
        }
        cache
            .as_ref()
            .and_then(|(_, keys)| keys.find(kid))
            .and_then(|jwk| DecodingKey::from_jwk(jwk).ok())
            .ok_or(VerificationError::SignatureInvalid)
    }

    /// Verify signature, issuer and validity period of `token`.
    ///
    /// # Errors
    /// [`VerificationError::SignatureInvalid`] if any of them is wrong, or a
    /// network error from downloading the keys.
    pub async fn verify(
        &self,
        client: &reqwest::Client,
        token: &str,
        algorithms: &[Algorithm],
        issuers: &[&str],
    ) -> Result<Value, VerificationError> {
        let kid = decode_header(token)
            .ok()
            .and_then(|h| h.kid)
            .ok_or_else(|| VerificationError::Malformed("token without key id".to_owned()))?;
        let key = self.key(client, &kid).await?;
        verify_token(token, &key, algorithms, issuers)
    }
}

fn verify_token(
    token: &str,
    key: &DecodingKey,
    algorithms: &[Algorithm],
    issuers: &[&str],
) -> Result<Value, VerificationError> {
    let mut validation = Validation::new(algorithms[0]);
    validation.algorithms = algorithms.to_vec();
    validation.set_issuer(issuers);
    validation.set_required_spec_claims(&["exp", "iss"]);
    validation.validate_nbf = true;
    validation.validate_aud = false;
    jsonwebtoken::decode::<Value>(token, key, &validation)
        .map(|t| t.claims)
        .map_err(|_| VerificationError::SignatureInvalid)
}

/// HTTPS client for a fixed service: no redirects, bounded time.
///
/// # Errors
/// [`VerificationError::NetworkError`] if the TLS backend can't be set up.
pub fn client() -> Result<reqwest::Client, VerificationError> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerificationError::NetworkError(e.to_string()))
}

/// Send an attestation request and return the token in the answer.
///
/// # Errors
/// [`VerificationError::NetworkError`], or [`VerificationError::ServiceError`]
/// with the service's own message if it refuses the quote.
pub async fn post(
    request: reqwest::RequestBuilder,
    service: &str,
) -> Result<String, VerificationError> {
    #[derive(serde::Deserialize)]
    struct Answer {
        token: String,
    }
    let network = |e: reqwest::Error| VerificationError::NetworkError(e.to_string());
    let resp = request.send().await.map_err(network)?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(VerificationError::ServiceError(format!(
            "{service} returned {status}: {body}"
        )));
    }
    resp.json::<Answer>()
        .await
        .map(|a| a.token)
        .map_err(network)
}

/// Parse a service base URL: HTTPS, on `domain` or below it, and nothing else.
///
/// # Errors
/// [`VerificationError::Malformed`] or [`VerificationError::PolicyViolation`].
pub fn service_url(endpoint: &str, domain: &str) -> Result<String, VerificationError> {
    let url = reqwest::Url::parse(endpoint)
        .map_err(|e| VerificationError::Malformed(format!("invalid endpoint: {e}")))?;
    let host = url.host_str().unwrap_or_default();
    let below = host
        .strip_suffix(domain)
        .is_some_and(|p| p.is_empty() || p.ends_with('.'));
    let plain = url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    if url.scheme() != "https" || !below || !plain {
        return Err(refused(format!("endpoint must be https://<name>.{domain}")));
    }
    Ok(format!("https://{host}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: [u8; 64] = [7; 64];

    fn policy() -> TokenPolicy {
        TokenPolicy {
            measurements: vec![vec![1; 48]],
            ..Default::default()
        }
    }

    fn quote(hcl_runtime_data: Option<Vec<u8>>) -> HardwareQuote {
        HardwareQuote {
            quote: vec![],
            hcl_runtime_data,
            tee: Tee::Tdx,
        }
    }

    fn good() -> Appraisal {
        Appraisal {
            report_data: Some(D.to_vec()),
            measurement: Some(vec![1; 48]),
            debug: Some(false),
            tcb_status: Some("UpToDate".to_owned()),
        }
    }

    #[test]
    fn accepts_only_a_complete_matching_appraisal() {
        let check = |a: Appraisal, p: &TokenPolicy| a.check(&quote(None), &D, p, "test");
        let ok = check(good(), &policy()).unwrap();
        assert_eq!(ok.claims.tee_class, Some(TeeClass::IntelTdx));
        assert_eq!(ok.measurement, Some("01".repeat(48)));

        // No measurement is trusted unless the relying party named it.
        assert!(check(good(), &TokenPolicy::default()).is_err());

        let bad: [fn(&mut Appraisal); 8] = [
            |a| a.report_data = None,
            |a| a.report_data = Some(vec![8; 64]),
            |a| a.measurement = None,
            |a| a.measurement = Some(vec![2; 48]),
            |a| a.debug = None,
            |a| a.debug = Some(true),
            |a| a.tcb_status = None,
            |a| a.tcb_status = Some("OutOfDate".to_owned()),
        ];
        for (i, change) in bad.into_iter().enumerate() {
            let mut a = good();
            change(&mut a);
            assert!(check(a, &policy()).is_err(), "case {i}");
        }
    }

    #[test]
    fn azure_guests_are_bound_through_the_runtime_data() {
        use sha2::Digest as _;
        let runtime = serde_json::json!({ "user-data": hex::encode(D) }).to_string();
        let mut embedded = sha2::Sha256::digest(&runtime).to_vec();
        embedded.resize(64, 0);
        let appraisal = || Appraisal {
            report_data: Some(embedded.clone()),
            ..good()
        };
        let q = quote(Some(runtime.into_bytes()));
        assert!(appraisal().check(&q, &D, &policy(), "test").is_ok());
        assert!(appraisal().check(&q, &[8; 64], &policy(), "test").is_err());
        assert!(good().check(&q, &D, &policy(), "test").is_err());
    }

    #[test]
    fn endpoints_must_be_the_service_over_https() {
        let ok = |u| service_url(u, "attest.azure.net").is_ok();
        assert!(ok("https://tenant.attest.azure.net/"));
        assert!(!ok("http://tenant.attest.azure.net"));
        assert!(!ok("https://attacker.example"));
        assert!(!ok("https://evilattest.azure.net"));
        assert!(!ok("https://attest.azure.net.attacker.example"));
        assert!(!ok("https://tenant.attest.azure.net/x?y"));
        assert!(!ok("https://u@tenant.attest.azure.net"));
    }

    #[test]
    fn tokens_need_a_valid_signature_issuer_and_period() {
        use aws_lc_rs::encoding::AsDer as _;
        use aws_lc_rs::signature::KeyPair as _;
        use jsonwebtoken::{EncodingKey, Header, encode};
        let pair =
            |()| aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let (a, b) = (pair(()), pair(()));
        let public =
            |k: &aws_lc_rs::rsa::KeyPair| DecodingKey::from_rsa_der(k.public_key().as_ref());
        let der: aws_lc_rs::encoding::Pkcs8V1Der = a.as_der().unwrap();
        let token = |alg, iss: &str, exp: u64| {
            let claims = serde_json::json!({ "iss": iss, "exp": exp });
            let pem = format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                <base64ct::Base64 as base64ct::Encoding>::encode_string(der.as_ref())
            );
            let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
            encode(&Header::new(alg), &claims, &key).unwrap()
        };
        let far = 4_000_000_000;
        let algs = [Algorithm::PS384];
        let check = |t: &str, k: &DecodingKey| verify_token(t, k, &algs, &["me"]).is_ok();
        assert!(check(&token(Algorithm::PS384, "me", far), &public(&a)));
        assert!(!check(&token(Algorithm::PS384, "me", far), &public(&b)));
        assert!(!check(&token(Algorithm::PS384, "other", far), &public(&a)));
        assert!(!check(&token(Algorithm::PS384, "me", 1), &public(&a)));
        assert!(!check(&token(Algorithm::RS256, "me", far), &public(&a)));
    }
}
