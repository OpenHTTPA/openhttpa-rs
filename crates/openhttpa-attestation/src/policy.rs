// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

use crate::verifier::{PolicyEngine, VerificationError, VerificationResult};
use serde::{Deserialize, Serialize};

/// Classify the underlying silicon attestation root signature curve strength
/// (in elliptic-curve bit equivalent) from an EAT `hwmodel` claim.
///
/// Because operators cannot modify existing TEE silicon (e.g., Intel TDX/SGX
/// DCAP emits ECDSA P-256 while AMD SEV-SNP, AWS Nitro, and NVIDIA Hopper
/// Confidential Computing emit ECDSA P-384), policy engines use this classifier
/// to enforce defense-in-depth rules such as requiring composite attestation
/// whenever the primary silicon root is 256-bit.
///
/// Returns `None` for unrecognized, mock, or unverified hardware models so
/// strict policies fail closed.
#[must_use]
pub fn classify_silicon_root_bits(hwmodel: &str) -> Option<u16> {
    let lower = hwmodel.to_ascii_lowercase();
    if lower.contains("mock") || lower.contains("simulat") {
        return None;
    }
    if lower.contains("sev")
        || lower.contains("snp")
        || lower.contains("amd")
        || lower.contains("milan")
        || lower.contains("genoa")
        || lower.contains("turin")
        || lower.contains("nitro")
        || lower.contains("aws")
        || lower.contains("nvidia")
        || lower.contains("hopper")
        || lower.contains("blackwell")
        || lower.contains("h100")
        || lower.contains("h200")
        || lower.contains("b100")
        || lower.contains("b200")
    {
        return Some(384);
    }
    if lower.contains("tdx") || lower.contains("sgx") || lower.contains("intel") {
        return Some(256);
    }
    None
}

/// A simple rule-based policy for attestation.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SimplePolicy {
    /// List of allowed hardware models.
    pub allowed_hwmodels: Vec<String>,
    /// Minimum TCB version string.
    pub min_hwversion: Option<String>,
    /// Whether to allow debug builds.
    pub allow_debug: bool,
    /// Minimum Security Version.
    pub min_security_version: Option<u16>,
    /// Minimum silicon attestation root curve strength in bits (e.g. `Some(384)`
    /// to require P-384+ silicon roots such as AMD SEV-SNP / AWS Nitro and
    /// reject standalone P-256 Intel DCAP quotes). Fails closed if `hwmodel`
    /// is missing or unrecognized.
    #[serde(default)]
    pub min_silicon_root_bits: Option<u16>,
    /// Defense-in-depth mitigation for environments that must retain Intel
    /// TDX/SGX (ECDSA P-256 DCAP): when `true`, a primary quote whose silicon
    /// root is below 384 bits (e.g. P-256) is accepted **only** if
    /// `result.secondary` contains at least one verified hardware quote whose
    /// silicon root is >= 384 bits (e.g. NVIDIA Hopper GPU P-384 or AMD
    /// SEV-SNP / AWS Nitro co-attestation). Fails closed on missing/unknown
    /// `hwmodel`.
    #[serde(default)]
    pub require_composite_for_p256: bool,
}

impl PolicyEngine for SimplePolicy {
    fn evaluate<'a>(
        &'a self,
        result: &'a VerificationResult,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), VerificationError>> + Send + 'a>,
    > {
        Box::pin(async move {
            // SEC-05: In non-debug (release) builds, `allow_debug = true` is never
            // legitimate.  Panic loudly rather than silently accepting a debug TEE
            // quote in production.
            #[cfg(not(debug_assertions))]
            if self.allow_debug {
                panic!(
                    "SEC-05: SimplePolicy.allow_debug = true is forbidden in release builds. \
                 Set allow_debug = false or use a test/development build."
                );
            }

            // 1. Check debug status
            result.reject_debug_builds(self.allow_debug)?;

            // 2. Check hardware model
            if !self.allowed_hwmodels.is_empty() {
                if let Some(ref model) = result.claims.hwmodel {
                    if !self.allowed_hwmodels.contains(model) {
                        return Err(VerificationError::PolicyViolation(format!(
                            "unauthorized hardware model: {model}"
                        )));
                    }
                } else {
                    return Err(VerificationError::PolicyViolation(
                        "hardware model claim missing".to_owned(),
                    ));
                }
            }

            // 3. Check hardware version (TCB) — fail closed if min_hwversion is required
            //    but the quote did not supply a hwversion claim.
            if let Some(ref min_v) = self.min_hwversion {
                if let Some(ref v) = result.claims.hwversion {
                    if !is_version_at_least(v, min_v) {
                        return Err(VerificationError::PolicyViolation(format!(
                            "hardware version {v} is below minimum {min_v}"
                        )));
                    }
                } else {
                    return Err(VerificationError::PolicyViolation(
                        "hardware version claim missing".to_owned(),
                    ));
                }
            }

            // 4. Check Security Version
            if let Some(min_sv) = self.min_security_version {
                if let Some(sv) = result.claims.security_version {
                    if sv < min_sv {
                        return Err(VerificationError::PolicyViolation(format!(
                            "security version {sv} is below minimum {min_sv}"
                        )));
                    }
                } else {
                    return Err(VerificationError::PolicyViolation(
                        "security version claim missing".to_owned(),
                    ));
                }
            }

            // 5. Check silicon attestation root curve strength (Dec 2026 P-256 mitigation).
            if self.min_silicon_root_bits.is_some() || self.require_composite_for_p256 {
                let model = result.claims.hwmodel.as_deref().ok_or_else(|| {
                    VerificationError::PolicyViolation(
                        "hardware model claim missing; cannot classify silicon root curve"
                            .to_owned(),
                    )
                })?;
                let primary_bits = classify_silicon_root_bits(model).ok_or_else(|| {
                    VerificationError::PolicyViolation(format!(
                        "unrecognized silicon root curve for hardware model: {model}"
                    ))
                })?;

                if let Some(min_bits) = self.min_silicon_root_bits
                    && primary_bits < min_bits
                {
                    return Err(VerificationError::PolicyViolation(format!(
                        "silicon root curve strength {primary_bits}-bit for '{model}' is below required minimum {min_bits}-bit"
                    )));
                }

                if self.require_composite_for_p256 && primary_bits < 384 {
                    let has_strong_secondary = result.secondary.iter().any(|sec| {
                        sec.claims
                            .hwmodel
                            .as_deref()
                            .and_then(classify_silicon_root_bits)
                            .is_some_and(|bits| bits >= 384)
                    });
                    if !has_strong_secondary {
                        return Err(VerificationError::PolicyViolation(format!(
                            "standalone {primary_bits}-bit silicon quote ('{model}') rejected: \
                             require_composite_for_p256 demands at least one verified >=384-bit \
                             secondary hardware quote (e.g. AMD SEV-SNP, AWS Nitro, or NVIDIA Hopper GPU)"
                        )));
                    }
                }
            }

            Ok(())
        })
    }
}

/// Helper to compare version strings (e.g. "1.10.1") numerically.
/// Returns `false` if either version string is empty or contains non-numeric components.
fn is_version_at_least(v: &str, min_v: &str) -> bool {
    let Ok(v_parts) = v
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let Ok(min_parts) = min_v
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };

    for (a, b) in v_parts.iter().zip(min_parts.iter()) {
        if a > b {
            return true;
        }
        if a < b {
            return false;
        }
    }
    v_parts.len() >= min_parts.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openhttpa_proto::EatClaims;

    fn make_result(hwmodel: Option<&str>) -> VerificationResult {
        VerificationResult {
            claims: EatClaims {
                hwmodel: hwmodel.map(ToOwned::to_owned),
                dbgstat: Some(0),
                ..EatClaims::default()
            },
            ..VerificationResult::default()
        }
    }

    #[test]
    fn classify_silicon_root_bits_known_models() {
        assert_eq!(classify_silicon_root_bits("Intel TDX DCAP"), Some(256));
        assert_eq!(classify_silicon_root_bits("Intel SGX"), Some(256));
        assert_eq!(classify_silicon_root_bits("AMD SEV-SNP Genoa"), Some(384));
        assert_eq!(classify_silicon_root_bits("AWS Nitro Enclave"), Some(384));
        assert_eq!(classify_silicon_root_bits("NVIDIA H100 Hopper"), Some(384));
        assert_eq!(classify_silicon_root_bits("Mock-TEE"), None);
        assert_eq!(classify_silicon_root_bits("Unknown-Vendor"), None);
    }

    #[tokio::test]
    async fn require_composite_for_p256_rejects_standalone_tdx() {
        let policy = SimplePolicy {
            require_composite_for_p256: true,
            ..SimplePolicy::default()
        };
        let tdx = make_result(Some("Intel TDX"));
        let err = policy.evaluate(&tdx).await.unwrap_err();
        assert!(matches!(err, VerificationError::PolicyViolation(_)));
    }

    #[tokio::test]
    async fn require_composite_for_p256_accepts_tdx_plus_hopper_gpu() {
        let policy = SimplePolicy {
            require_composite_for_p256: true,
            ..SimplePolicy::default()
        };
        let mut tdx = make_result(Some("Intel TDX"));
        tdx.secondary.push(make_result(Some("NVIDIA H100 Hopper")));
        policy.evaluate(&tdx).await.unwrap();
    }

    #[tokio::test]
    async fn require_composite_for_p256_rejects_tdx_plus_p256_only() {
        let policy = SimplePolicy {
            require_composite_for_p256: true,
            ..SimplePolicy::default()
        };
        let mut tdx = make_result(Some("Intel TDX"));
        tdx.secondary.push(make_result(Some("Intel SGX")));
        let err = policy.evaluate(&tdx).await.unwrap_err();
        assert!(matches!(err, VerificationError::PolicyViolation(_)));
    }

    #[tokio::test]
    async fn require_composite_for_p256_accepts_standalone_sev_snp() {
        let policy = SimplePolicy {
            require_composite_for_p256: true,
            min_silicon_root_bits: Some(384),
            ..SimplePolicy::default()
        };
        let snp = make_result(Some("AMD SEV-SNP Genoa"));
        policy.evaluate(&snp).await.unwrap();
    }

    #[tokio::test]
    async fn min_silicon_root_bits_384_rejects_tdx_and_unknown() {
        let policy = SimplePolicy {
            min_silicon_root_bits: Some(384),
            ..SimplePolicy::default()
        };
        assert!(
            policy
                .evaluate(&make_result(Some("Intel TDX")))
                .await
                .is_err()
        );
        assert!(
            policy
                .evaluate(&make_result(Some("Unknown")))
                .await
                .is_err()
        );
        assert!(policy.evaluate(&make_result(None)).await.is_err());
    }

    #[test]
    fn simple_policy_serde_backward_compatible() {
        let legacy_json = r#"{"allowed_hwmodels":[],"min_hwversion":null,"allow_debug":false,"min_security_version":null}"#;
        let parsed: SimplePolicy = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.min_silicon_root_bits, None);
        assert!(!parsed.require_composite_for_p256);
    }
}
