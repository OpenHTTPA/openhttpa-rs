// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Intel Trust Authority (ITA) verifier for TDX and SGX quotes.
//!
//! The quote goes to ITA, whose signed token is then checked against the
//! relying party's measurements ([`crate::token`]).

use base64ct::{Base64, Encoding as _};
use jsonwebtoken::Algorithm;
use openhttpa_proto::AttestQuote;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::token::{self, Appraisal, SigningKeys, Tee, TokenPolicy, flag_claim, hex_claim};
use crate::verifier::{QuoteVerifier, VerificationError, VerificationResult};

/// Verifies TDX and SGX quotes with Intel Trust Authority.
///
/// Refuses everything until the accepted measurements are set.
pub struct ItaVerifier {
    /// H-04: zeroized on drop.
    api_key: Zeroizing<String>,
    api: String,
    portal: String,
    policy: TokenPolicy,
    client: reqwest::Client,
    keys: SigningKeys,
}

impl ItaVerifier {
    /// Create a verifier for `endpoint`, ITA's API base URL for your region:
    /// `https://api.trustauthority.intel.com` or
    /// `https://api.eu.trustauthority.intel.com`.
    ///
    /// # Errors
    /// If the endpoint is not one of ITA's HTTPS API hosts.
    pub fn try_new(
        api_key: impl Into<String>,
        endpoint: &str,
        policy: TokenPolicy,
    ) -> Result<Self, VerificationError> {
        let api = token::service_url(endpoint, "trustauthority.intel.com")?;
        // Tokens are issued by, and their keys served from, the portal host.
        let region = api.strip_prefix("https://api.").ok_or_else(|| {
            VerificationError::PolicyViolation(
                "ITA endpoint must be the API host, https://api.…".to_owned(),
            )
        })?;
        let portal = format!("https://portal.{region}");
        Ok(Self {
            api_key: Zeroizing::new(api_key.into()),
            keys: SigningKeys::new(format!("{portal}/certs")),
            api,
            portal,
            policy,
            client: token::client()?,
        })
    }
}

fn appraisal(claims: &Value, tee: Tee) -> Appraisal {
    let (report_data, measurement, debug) = match tee {
        Tee::Tdx => ("tdx_report_data", "tdx_mrtd", "tdx_is_debuggable"),
        Tee::Sgx => ("sgx_report_data", "sgx_mrenclave", "sgx_is_debuggable"),
    };
    Appraisal {
        report_data: hex_claim(claims, report_data),
        measurement: hex_claim(claims, measurement),
        debug: flag_claim(claims, debug),
        tcb_status: claims
            .get("attester_tcb_status")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

impl QuoteVerifier for ItaVerifier {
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
            let body = serde_json::json!({
                "quote": Base64::encode_string(&quote.quote),
                "token_signing_alg": "PS384",
            });
            let request = self
                .client
                .post(format!("{}/appraisal/v1/attest", self.api))
                .header("x-api-key", self.api_key.as_str())
                .header("accept", "application/json")
                .json(&body);
            let answer = token::post(request, "ITA").await?;
            let claims = self
                .keys
                .verify(
                    &self.client,
                    &answer,
                    &[Algorithm::PS384],
                    // v1 tokens carry the product name as their issuer.
                    &[&self.portal, "Intel Trust Authority"],
                )
                .await?;
            appraisal(&claims, quote.tee).check(&quote, report_data, &self.policy, "ita")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ita_api_hosts_get_the_api_key() {
        let new = |url| ItaVerifier::try_new("key", url, TokenPolicy::default());
        let eu = new("https://api.eu.trustauthority.intel.com").unwrap();
        assert_eq!(eu.portal, "https://portal.eu.trustauthority.intel.com");
        assert!(new("https://api.trustauthority.intel.com").is_ok());
        assert!(new("https://portal.trustauthority.intel.com").is_err());
        assert!(new("http://api.trustauthority.intel.com").is_err());
        assert!(new("https://api.trustauthority.intel.com.attacker.example").is_err());
    }

    #[test]
    fn reads_the_documented_claims() {
        let claims = serde_json::json!({
            "tdx_report_data": "05".repeat(64),
            "tdx_mrtd": "01".repeat(48),
            "tdx_is_debuggable": false,
            "attester_tcb_status": "UpToDate",
        });
        let quote = token::HardwareQuote {
            quote: vec![],
            hcl_runtime_data: None,
            tee: Tee::Tdx,
        };
        let policy = TokenPolicy {
            measurements: vec![vec![1; 48]],
            ..Default::default()
        };
        let check = |tee, d| appraisal(&claims, tee).check(&quote, d, &policy, "ita");
        assert!(check(Tee::Tdx, &[5; 64]).is_ok());
        assert!(check(Tee::Tdx, &[6; 64]).is_err());
        assert!(check(Tee::Sgx, &[5; 64]).is_err());
    }
}
