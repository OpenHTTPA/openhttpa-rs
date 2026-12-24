// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Azure Attestation (MAA) verifier for TDX and SGX quotes.
//!
//! The quote goes to the configured MAA instance, whose signed token is then
//! checked against the relying party's measurements ([`crate::token`]).

use base64ct::{Base64UrlUnpadded, Encoding as _};
use jsonwebtoken::Algorithm;
use openhttpa_proto::AttestQuote;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::token::{
    self, Appraisal, HardwareQuote, SigningKeys, Tee, TokenPolicy, flag_claim, hex_claim,
};
use crate::verifier::{QuoteVerifier, VerificationError, VerificationResult};

/// Offset of `REPORTDATA` in an SGX quote: 48-byte header, then the last 64
/// bytes of the 384-byte report body.
const SGX_REPORT_DATA: std::ops::Range<usize> = 368..432;

/// Verifies TDX and SGX quotes with Azure Attestation.
///
/// Refuses everything until both the policy hash and the measurements are set.
pub struct MaaVerifier {
    endpoint: String,
    policy_hash: Option<String>,
    policy: TokenPolicy,
    client: reqwest::Client,
    keys: SigningKeys,
}

impl MaaVerifier {
    /// Create a verifier for `endpoint`, e.g. `https://tenant.eus2.attest.azure.net`.
    ///
    /// # Errors
    /// If the endpoint is not an HTTPS `*.attest.azure.net` base URL.
    pub fn try_new(endpoint: impl AsRef<str>) -> Result<Self, VerificationError> {
        let endpoint = token::service_url(endpoint.as_ref(), "attest.azure.net")?;
        Ok(Self {
            keys: SigningKeys::new(format!("{endpoint}/certs")),
            endpoint,
            policy_hash: None,
            policy: TokenPolicy::default(),
            client: token::client()?,
        })
    }

    /// Pin the MAA policy (`x-ms-policy-hash`) whose results are accepted.
    #[must_use]
    pub fn with_expected_policy_hash(mut self, hash: impl Into<String>) -> Self {
        self.policy_hash = Some(hash.into());
        self
    }

    /// Set the accepted measurements and TCB statuses.
    #[must_use]
    pub fn with_policy(mut self, policy: TokenPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn appraise(
        &self,
        claims: &Value,
        quote: &HardwareQuote,
        report_data: &[u8; 64],
    ) -> Result<VerificationResult, VerificationError> {
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let refused = |m: &str| VerificationError::PolicyViolation(m.to_owned());
        let hash = self.policy_hash.as_deref();
        if hash.is_none() || text("x-ms-policy-hash") != hash {
            return Err(refused("MAA policy hash is not the pinned one"));
        }
        // Ties the token to the quote we sent.
        if text("nonce") != Some(&Base64UrlUnpadded::encode_string(report_data)) {
            return Err(refused("MAA token is for another request"));
        }
        let appraisal = match quote.tee {
            Tee::Tdx => Appraisal {
                report_data: hex_claim(claims, "tdx_report_data"),
                measurement: hex_claim(claims, "tdx_mrtd"),
                debug: flag_claim(claims, "tdx_td_attributes_debug"),
                tcb_status: text("attester_tcb_status").map(str::to_owned),
            },
            // The token has no claims for these two; MAA checked the quote's
            // signature, so its report data can be read from the quote. MAA
            // only issues SGX tokens for a TCB that its pinned policy accepts.
            Tee::Sgx => Appraisal {
                report_data: quote.quote.get(SGX_REPORT_DATA).map(<[u8]>::to_vec),
                measurement: hex_claim(claims, "x-ms-sgx-mrenclave"),
                debug: flag_claim(claims, "x-ms-sgx-is-debuggable"),
                tcb_status: Some("UpToDate".to_owned()),
            },
        };
        // `MaaRuntimeDataTeeProvider` puts the hash of the session's report data
        // into the quote, which binds it just as well.
        let mut hashed = [0u8; 64];
        hashed[..32].copy_from_slice(&Sha256::digest(report_data));
        let expected = if appraisal.report_data.as_deref() == Some(&hashed[..]) {
            &hashed
        } else {
            report_data
        };
        appraisal.check(quote, expected, &self.policy, "maa")
    }
}

impl QuoteVerifier for MaaVerifier {
    fn verify<'a>(
        &'a self,
        quote: &'a AttestQuote,
        report_data: &'a [u8; 64],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<VerificationResult, VerificationError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let quote = token::hardware_quote(quote)?;
            let path = match quote.tee {
                Tee::Tdx => "TdxVm?api-version=2025-06-01",
                Tee::Sgx => "SgxEnclave?api-version=2022-08-01",
            };
            let body = serde_json::json!({
                "quote": Base64UrlUnpadded::encode_string(&quote.quote),
                "nonce": Base64UrlUnpadded::encode_string(report_data),
            });
            let url = format!("{}/attest/{path}", self.endpoint);
            let answer = token::post(self.client.post(url).json(&body), "MAA").await?;
            let claims = self
                .keys
                .verify(
                    &self.client,
                    &answer,
                    &[Algorithm::RS256],
                    &[&self.endpoint],
                )
                .await?;
            self.appraise(&claims, &quote, report_data)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: [u8; 64] = [0x5a; 64];

    fn verifier() -> MaaVerifier {
        MaaVerifier::try_new("https://tenant.attest.azure.net")
            .unwrap()
            .with_expected_policy_hash("pinned")
            .with_policy(TokenPolicy {
                measurements: vec![vec![1; 48], vec![1; 32]],
                ..Default::default()
            })
    }

    fn claims() -> Value {
        serde_json::json!({
            "x-ms-policy-hash": "pinned",
            "nonce": Base64UrlUnpadded::encode_string(&D),
            "tdx_report_data": hex::encode(D),
            "tdx_mrtd": "01".repeat(48),
            "tdx_td_attributes_debug": false,
            "attester_tcb_status": "UpToDate",
        })
    }

    fn quote(tee: Tee) -> HardwareQuote {
        let mut quote = vec![0; 432];
        quote[SGX_REPORT_DATA].copy_from_slice(&D);
        HardwareQuote {
            quote,
            hcl_runtime_data: None,
            tee,
        }
    }

    #[test]
    fn a_debug_td_is_refused_by_its_real_claim_name() {
        let v = verifier();
        let q = quote(Tee::Tdx);
        assert!(v.appraise(&claims(), &q, &D).is_ok());
        for debug in [serde_json::json!(true), Value::Null] {
            let mut c = claims();
            c["tdx_td_attributes_debug"] = debug;
            assert!(v.appraise(&c, &q, &D).is_err());
        }
    }

    #[test]
    fn policy_hash_nonce_and_measurement_are_required() {
        let q = quote(Tee::Tdx);
        for name in ["x-ms-policy-hash", "nonce", "tdx_mrtd", "tdx_report_data"] {
            let mut c = claims();
            c.as_object_mut().unwrap().remove(name);
            assert!(verifier().appraise(&c, &q, &D).is_err(), "{name}");
        }
        let unpinned = MaaVerifier {
            policy_hash: None,
            ..verifier()
        };
        let mut c = claims();
        c.as_object_mut().unwrap().remove("x-ms-policy-hash");
        assert!(unpinned.appraise(&c, &q, &D).is_err());
    }

    #[test]
    fn sgx_report_data_comes_from_the_quote() {
        let c = serde_json::json!({
            "x-ms-policy-hash": "pinned",
            "nonce": Base64UrlUnpadded::encode_string(&D),
            "x-ms-sgx-mrenclave": "01".repeat(32),
            "x-ms-sgx-is-debuggable": false,
        });
        let mut q = quote(Tee::Sgx);
        assert!(verifier().appraise(&c, &q, &D).is_ok());
        q.quote[400] ^= 1;
        assert!(verifier().appraise(&c, &q, &D).is_err());
    }

    /// Quotes from `openhttpa_tee::maa_runtime_data` carry `SHA256(D)`.
    #[test]
    fn hashed_report_data_binds_the_session_too() {
        use openhttpa_tee::maa_runtime_data::MaaRuntimeDataTeeProvider;
        use openhttpa_tee::mock::MockTeeProvider;
        use openhttpa_tee::{QuoteRequest, TeeProvider as _};
        use std::sync::{Arc, Mutex};

        /// Keeps the report data that reaches the hardware.
        struct Hardware(Mutex<Vec<u8>>);
        impl openhttpa_tee::TeeProvider for Hardware {
            fn quote_type(&self) -> openhttpa_proto::QuoteType {
                openhttpa_proto::QuoteType::Mock
            }
            fn generate_quote(
                &self,
                request: &QuoteRequest,
            ) -> Result<AttestQuote, openhttpa_tee::provider::TeeProviderError> {
                *self.0.lock().unwrap() = request.report_data.to_vec();
                openhttpa_tee::TeeProvider::generate_quote(&MockTeeProvider::default(), request)
            }
            fn is_available(&self) -> bool {
                true
            }
        }
        let hardware = Arc::new(Hardware(Mutex::default()));
        MaaRuntimeDataTeeProvider::new(hardware.clone())
            .generate_quote(&QuoteRequest { report_data: D })
            .unwrap();

        let mut c = claims();
        c["tdx_report_data"] = hex::encode(&*hardware.0.lock().unwrap()).into();
        let q = quote(Tee::Tdx);
        assert!(verifier().appraise(&c, &q, &D).is_ok());

        // The hash of another session's data stays refused.
        let other = [0x11; 64];
        c["nonce"] = Base64UrlUnpadded::encode_string(&other).into();
        assert!(verifier().appraise(&c, &q, &other).is_err());
    }
}
