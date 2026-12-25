// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! NVIDIA GPU attestation provider.
//!
//! Reads each GPU's signed report and certificate chain from the NVIDIA driver
//! (NVML). The GPUs must run in confidential computing mode. The evidence only
//! means something once NVIDIA's attestation service has checked it, see
//! `NvidiaRemoteVerifier` in `openhttpa-attestation`.

use base64ct::{Base64, Encoding as _};
use bytes::Bytes;
use nvml_wrapper::Nvml;
use nvml_wrapper::enums::device::DeviceArchitecture;
use nvml_wrapper::error::NvmlError;
use openhttpa_proto::{AttestQuote, QuoteType};

use crate::evidence::{
    AttestationEvidence, NvidiaDeviceEvidence, NvidiaGpuEvidence, NvidiaGpuEvidenceList,
    nvidia_gpu_nonce,
};
use crate::provider::{QuoteRequest, TeeAdapter, TeeProvider, TeeProviderError};

/// NVIDIA GPU attestation provider. A quote covers every GPU in the machine.
pub struct NvidiaGpuTeeProvider;

fn nvml_error(error: &NvmlError) -> TeeProviderError {
    TeeProviderError::QuoteGeneration(format!("NVIDIA driver: {error}"))
}

fn collect(nonce: [u8; 32]) -> Result<NvidiaGpuEvidenceList, TeeProviderError> {
    let nvml = Nvml::init().map_err(|e| nvml_error(&e))?;
    let count = nvml.device_count().map_err(|e| nvml_error(&e))?;
    let mut arch = None;
    let mut evidence_list = Vec::new();
    for index in 0..count {
        let device = nvml.device_by_index(index).map_err(|e| nvml_error(&e))?;
        let this = match device.architecture().map_err(|e| nvml_error(&e))? {
            DeviceArchitecture::Hopper => "HOPPER",
            DeviceArchitecture::Blackwell => "BLACKWELL",
            other => {
                return Err(TeeProviderError::NotAvailable(format!(
                    "{other} GPUs have no attestation support"
                )));
            }
        };
        if *arch.get_or_insert(this) != this {
            return Err(TeeProviderError::NotAvailable(
                "GPUs of different architectures can't share a quote".to_owned(),
            ));
        }
        let report = device
            .confidential_compute_gpu_attestation_report(nonce)
            .map_err(|e| nvml_error(&e))?;
        let chain = device
            .confidential_compute_gpu_certificate()
            .map_err(|e| nvml_error(&e))?;
        evidence_list.push(NvidiaDeviceEvidence {
            evidence: Base64::encode_string(&report.attestation_report),
            certificate: Base64::encode_string(&chain.attestation_cert_chain),
        });
    }
    let arch = arch.ok_or_else(|| TeeProviderError::NotAvailable("no NVIDIA GPU".to_owned()))?;
    Ok(NvidiaGpuEvidenceList {
        arch: arch.to_owned(),
        evidence_list,
    })
}

impl TeeAdapter for NvidiaGpuTeeProvider {
    fn quote_type(&self) -> QuoteType {
        QuoteType::NvidiaGpu
    }

    fn generate_evidence(
        &self,
        request: &QuoteRequest,
    ) -> Result<AttestationEvidence, TeeProviderError> {
        let list = collect(nvidia_gpu_nonce(&request.report_data))?;
        let evidence = serde_json::to_vec(&list)
            .map_err(|e| TeeProviderError::QuoteGeneration(e.to_string()))?;
        Ok(AttestationEvidence::NvidiaGpu(NvidiaGpuEvidence {
            evidence: evidence.into(),
        }))
    }

    /// True if there is a GPU and it runs in confidential computing mode.
    fn is_available(&self) -> bool {
        Nvml::init()
            .and_then(|nvml| {
                nvml.device_by_index(0)?
                    .confidential_compute_gpu_certificate()
                    .map(|_| ())
            })
            .is_ok()
    }
}

impl TeeProvider for NvidiaGpuTeeProvider {
    fn quote_type(&self) -> QuoteType {
        <Self as TeeAdapter>::quote_type(self)
    }

    fn generate_quote(&self, request: &QuoteRequest) -> Result<AttestQuote, TeeProviderError> {
        self.generate_evidence(request)
            .map(|e| e.to_quote(Bytes::from(request.report_data.to_vec())))
    }

    fn is_available(&self) -> bool {
        <Self as TeeAdapter>::is_available(self)
    }
}
