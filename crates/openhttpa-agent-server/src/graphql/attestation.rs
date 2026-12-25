use async_graphql::*;
use base64ct::Encoding;
use openhttpa_config::ENV_ALLOW_MOCK_HARDWARE;
use openhttpa_proto::ReportData;
use openhttpa_tee::provider::{
    CompositeTeeProvider, TeeProvider, TeeProviderError, detect_all_providers,
};
use openhttpa_tee::{QuoteRequest, TeeConfig};
use sha2::{Digest, Sha384};

#[derive(SimpleObject)]
pub struct AgentAttestation {
    /// The quotes come from the mock provider and prove nothing.
    pub simulated: bool,
    /// One quote per TEE of this machine, the CPU first.
    pub quotes: Vec<AgentAttestationQuote>,
}

#[derive(SimpleObject)]
pub struct AgentAttestationQuote {
    pub quote_type: String,
    pub raw_base64: String,
    pub qudd_base64: String,
    pub collateral_uris: Vec<String>,
}

#[derive(Default)]
pub struct AttestationQuery;

#[Object]
impl AttestationQuery {
    /// Fresh quotes over SHA-384 of `nonce`, from the TEEs of this machine.
    async fn get_agent_attestation(&self, nonce: String) -> Result<AgentAttestation> {
        // Drivers block, a GPU for up to a second.
        tokio::task::spawn_blocking(move || attest(&nonce))
            .await?
            .map_err(|e| Error::new(format!("Attestation failed: {e}")))
    }
}

/// The hardware of this machine. Only without any, and only in debug builds that
/// opt in with `OPENHTTPA_ALLOW_MOCK_HARDWARE=1`, the mock provider (`true`).
fn providers() -> Result<(CompositeTeeProvider, bool), TeeProviderError> {
    let detect = |allow_mock| {
        detect_all_providers(&TeeConfig {
            allow_mock,
            preferred_type: None,
        })
    };
    let mock_allowed =
        cfg!(debug_assertions) && std::env::var(ENV_ALLOW_MOCK_HARDWARE).is_ok_and(|v| v == "1");
    match detect(false) {
        Err(TeeProviderError::NotAvailable(_)) if mock_allowed => Ok((detect(true)?, true)),
        hardware => Ok((hardware?, false)),
    }
}

fn attest(nonce: &str) -> Result<AgentAttestation, TeeProviderError> {
    let (tee, simulated) = providers()?;
    let digest: [u8; 48] = Sha384::digest(nonce).into();
    let quotes = tee.generate_quotes(&QuoteRequest {
        report_data: *ReportData::from_sha384(&digest).as_bytes(),
    })?;
    let quotes = quotes
        .iter()
        .map(|quote| AgentAttestationQuote {
            quote_type: quote.quote_type.to_string(),
            raw_base64: quote.raw_base64(),
            qudd_base64: base64ct::Base64::encode_string(&quote.qudd),
            collateral_uris: quote.collateral_uris.clone(),
        })
        .collect();
    Ok(AgentAttestation { simulated, quotes })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a machine with a TEE this checks its real quotes, elsewhere that there
    /// are none. In both cases nothing simulated may appear without the opt-in.
    #[test]
    #[cfg_attr(
        not(debug_assertions),
        ignore = "release builds refuse simulated hardware"
    )]
    fn nothing_is_simulated_unless_asked_for() {
        temp_env::with_var(ENV_ALLOW_MOCK_HARDWARE, None::<&str>, || {
            if let Ok(attestation) = attest("nonce") {
                assert!(!attestation.simulated);
                assert!(!attestation.quotes.is_empty());
            }
        });
        temp_env::with_var(ENV_ALLOW_MOCK_HARDWARE, Some("1"), || {
            let attestation = attest("nonce").unwrap();
            assert!(!attestation.quotes.is_empty());
        });
    }
}
