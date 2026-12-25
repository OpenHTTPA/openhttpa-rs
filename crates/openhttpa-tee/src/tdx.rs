// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Intel TDX provider using the Linux `configfs-tsm` report interface.
//!
//! The kernel (6.7 or later) exposes quote generation as plain files under
//! `/sys/kernel/config/tsm/report`, so no vendor library or unsafe code is
//! needed. Creating a report requires root or an equivalent grant on that
//! directory.

use crate::evidence::AttestationEvidence;
use crate::provider::{QuoteRequest, TeeAdapter, TeeProvider, TeeProviderError};
use bytes::Bytes;
use openhttpa_proto::{AttestQuote, QuoteType};

#[cfg(feature = "tdx")]
mod tsm {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(super) const REPORT_DIR: &str = "/sys/kernel/config/tsm/report";

    /// One report directory, removed again when dropped.
    struct Report(PathBuf);

    impl Drop for Report {
        fn drop(&mut self) {
            if let Err(e) = fs::remove_dir(&self.0) {
                tracing::warn!("could not remove {}: {e}", self.0.display());
            }
        }
    }

    /// Ask the kernel for a TD quote whose `REPORTDATA` is `report_data`.
    pub(super) fn tdx_quote(base: &Path, report_data: &[u8; 64]) -> io::Result<Vec<u8>> {
        static NEXT: AtomicU64 = AtomicU64::new(0);

        // A directory per call keeps concurrent handshakes apart.
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("openhttpa-{}-{id}", std::process::id()));
        fs::create_dir(&dir)?;
        let report = Report(dir);

        let provider = fs::read_to_string(report.0.join("provider"))?;
        if provider.trim() != "tdx_guest" {
            return Err(io::Error::other(format!(
                "configfs-tsm provider is '{}', not tdx_guest",
                provider.trim()
            )));
        }

        fs::write(report.0.join("inblob"), report_data)?;
        let quote = fs::read(report.0.join("outblob"))?;
        // The kernel counts writes. More than ours means that someone else
        // changed the input, so the quote may cover other data.
        let generation = fs::read_to_string(report.0.join("generation"))?;
        if generation.trim() != "1" {
            return Err(io::Error::other("report was modified concurrently"));
        }
        if quote.is_empty() {
            return Err(io::Error::other("kernel returned an empty TD quote"));
        }
        Ok(quote)
    }
}

/// Where the kernel (6.16 or later) lets root read and extend `RTMR3`.
#[cfg(feature = "tdx")]
const RTMR3: &str = "/sys/class/misc/tdx_guest/measurements/rtmr3:sha384";

/// Measure the model at `path` into `RTMR3`, so that every later quote names it
/// (ADR-010). Returns its [`crate::model::model_digest`].
///
/// Call it before loading the model, and load exactly the files it read. They
/// must be out of the host's reach by then: in memory (tmpfs), or on a disk with
/// integrity protection. The host can change an ordinary disk after this.
///
/// A register can't be reset without a restart of the guest. Calling this again
/// for the same model changes nothing. For another model it is an error.
///
/// # Errors
/// [`TeeProviderError::NotAvailable`] if the kernel doesn't offer the register,
/// and [`TeeProviderError::Config`] if something else was measured into it or the
/// model can't be read.
#[cfg(feature = "tdx")]
pub fn measure_model(path: &std::path::Path) -> Result<[u8; 48], TeeProviderError> {
    measure_model_into(std::path::Path::new(RTMR3), path)
}

#[cfg(feature = "tdx")]
fn measure_model_into(
    rtmr3: &std::path::Path,
    path: &std::path::Path,
) -> Result<[u8; 48], TeeProviderError> {
    let register = || {
        std::fs::read(rtmr3)
            .map_err(|e| TeeProviderError::NotAvailable(format!("{}: {e}", rtmr3.display())))
    };
    let before = register()?;
    let digest = crate::model::model_digest(path)
        .map_err(|e| TeeProviderError::Config(format!("model: {e}")))?;
    let expected = crate::model::rtmr3_with_model(&digest);
    if before == [0; 48] {
        std::fs::write(rtmr3, digest)
            .map_err(|e| TeeProviderError::NotAvailable(format!("{}: {e}", rtmr3.display())))?;
    }
    // Also catches another process that measured something at the same time.
    if register()? != expected {
        return Err(TeeProviderError::Config(
            "RTMR3 already holds another measurement; restart the guest to serve another model"
                .to_owned(),
        ));
    }
    Ok(digest)
}

/// TDX attestation provider.
pub struct TdxTeeProvider;

impl TeeAdapter for TdxTeeProvider {
    fn quote_type(&self) -> QuoteType {
        QuoteType::Tdx
    }

    #[cfg(feature = "tdx")]
    fn generate_evidence(
        &self,
        request: &QuoteRequest,
    ) -> Result<AttestationEvidence, TeeProviderError> {
        let quote = tsm::tdx_quote(std::path::Path::new(tsm::REPORT_DIR), &request.report_data)
            .map_err(|e| TeeProviderError::QuoteGeneration(format!("configfs-tsm: {e}")))?;
        Ok(AttestationEvidence::Tdx(crate::evidence::TdxEvidence {
            quote: Bytes::from(quote),
            // The verifier fetches PCK collateral from Intel itself.
            pck_cert_uri: None,
            hcl_runtime_data: None,
        }))
    }

    #[cfg(not(feature = "tdx"))]
    fn generate_evidence(
        &self,
        _request: &QuoteRequest,
    ) -> Result<AttestationEvidence, TeeProviderError> {
        Err(TeeProviderError::NotAvailable(
            "TDX feature not enabled at compile time".to_owned(),
        ))
    }

    fn is_available(&self) -> bool {
        #[cfg(feature = "tdx")]
        let res = std::path::Path::new("/dev/tdx_guest").exists()
            && std::path::Path::new(tsm::REPORT_DIR).is_dir();

        #[cfg(not(feature = "tdx"))]
        let res = false;

        res
    }
}

impl TeeProvider for TdxTeeProvider {
    fn quote_type(&self) -> QuoteType {
        QuoteType::Tdx
    }

    fn generate_quote(&self, request: &QuoteRequest) -> Result<AttestQuote, TeeProviderError> {
        self.generate_evidence(request)
            .map(|e| e.to_quote(Bytes::from(request.report_data.to_vec())))
    }

    fn is_available(&self) -> bool {
        <Self as TeeAdapter>::is_available(self)
    }

    /// Always fails: TDX has no sealing-key instruction. `MRTD` is public, so
    /// a key derived from it would not be secret.
    fn derive_key(&self, _context: &[u8]) -> Result<[u8; 32], TeeProviderError> {
        Err(TeeProviderError::NotAvailable(
            "TDX has no hardware sealing key".to_owned(),
        ))
    }
}

#[cfg(all(test, feature = "tdx"))]
mod tests {
    use super::*;

    #[test]
    fn missing_tsm_interface_is_an_error() {
        let missing = std::path::Path::new("/nonexistent/tsm/report");
        assert!(tsm::tdx_quote(missing, &[7u8; 64]).is_err());
    }

    /// `tests/integration/tests/tee_hardware.rs` covers the real register.
    #[test]
    fn a_register_with_another_measurement_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (rtmr3, model) = (dir.path().join("rtmr3"), dir.path().join("m.gguf"));
        std::fs::write(&model, "weights").unwrap();
        assert!(measure_model_into(&rtmr3, &model).is_err(), "no register");

        let digest = crate::model::model_digest(&model).unwrap();
        std::fs::write(&rtmr3, crate::model::rtmr3_with_model(&digest)).unwrap();
        assert_eq!(measure_model_into(&rtmr3, &model).unwrap(), digest);

        std::fs::write(&model, "other weights").unwrap();
        assert!(measure_model_into(&rtmr3, &model).is_err());
    }
}
