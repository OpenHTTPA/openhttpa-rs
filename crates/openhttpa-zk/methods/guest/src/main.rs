// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

#![no_main]
#![no_std]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

use risc0_zkvm::guest::env;
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;
use sha2::Digest;

risc0_zkvm::guest::entry!(main);

extern crate alloc;
use alloc::vec::Vec;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum ZkMode {
    Handshake,
    VerifiedAi,
    Oracle,
    DcapCompression,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
struct VaiInput {
    #[serde(with = "BigArray")]
    pub model_id: [u8; 32],
    #[serde(with = "BigArray")]
    pub input_hash: [u8; 32],
    #[serde(with = "BigArray")]
    pub output_hash: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct VaiOutput {
    #[serde(with = "BigArray")]
    pub model_id: [u8; 32],
    #[serde(with = "BigArray")]
    pub input_hash: [u8; 32],
    #[serde(with = "BigArray")]
    pub output_hash: [u8; 32],
    pub verified_at_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct ZkInput {
    pub mode: ZkMode,
    #[serde(with = "BigArray")]
    pub transcript_hash: [u8; 48],
    pub quote_bytes: Vec<u8>,
    #[serde(with = "BigArray")]
    pub report_data: [u8; 64],
    pub oracle_data: Option<Vec<u8>>,
    pub vai_data: Option<VaiInput>,
    pub dcap_collateral: Option<DcapCollateral>,
}

#[derive(Serialize, Deserialize)]
struct DcapCollateral {
    pub pck_cert: Vec<u8>,
    pub intermediate_ca: Vec<u8>,
    pub root_ca: Vec<u8>,
    pub tcb_info: Vec<u8>,
    pub qe_identity: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct ZkOutput {
    pub mode: ZkMode,
    #[serde(with = "BigArray")]
    pub transcript_hash: [u8; 48],
    pub is_valid: bool,
    pub oracle_payload_hash: [u8; 32],
    pub vai_output: Option<VaiOutput>,
    pub dcap_verified: bool,
    pub iat: u64,
}

fn main() {
    let input_bytes: Vec<u8> = env::read();
    let input: ZkInput = postcard::from_bytes(&input_bytes).expect("failed to deserialize input");

    // 1. Check the report_data binding (T-10 Domain Separation)
    // The report_data must bind the TEE's identity to the specific context.
    match input.mode {
        ZkMode::Handshake => {
            let mut hasher = sha2::Sha512::new();
            hasher.update(b"openhttpa hs server");
            hasher.update(input.transcript_hash);
            let expected_binding = hasher.finalize();
            assert_eq!(
                input.report_data[..],
                expected_binding[..],
                "Handshake binding mismatch in report_data"
            );
        }
        ZkMode::VerifiedAi => {
            let vai = input
                .vai_data
                .as_ref()
                .expect("VerifiedAi mode requires vai_data");

            let mut vai_hasher = sha2::Sha512::new();
            vai_hasher.update(b"openhttpa vai v1");
            vai_hasher.update(vai.model_id);
            vai_hasher.update(vai.input_hash);
            vai_hasher.update(vai.output_hash);
            let expected_binding = vai_hasher.finalize();

            assert_eq!(
                input.report_data[..],
                expected_binding[..],
                "AI provenance binding mismatch in report_data"
            );
        }
        ZkMode::Oracle => {
            let oracle_data = input
                .oracle_data
                .as_ref()
                .expect("Oracle mode requires oracle_data");
            let mut hasher = sha2::Sha512::new();
            hasher.update(b"openhttpa oracle v1");
            hasher.update(input.transcript_hash);
            hasher.update(oracle_data);
            let expected_binding = hasher.finalize();
            assert_eq!(
                input.report_data[..],
                expected_binding[..],
                "Oracle binding mismatch in report_data"
            );
        }
        ZkMode::DcapCompression => {
            let mut hasher = sha2::Sha512::new();
            hasher.update(b"openhttpa hs server");
            hasher.update(input.transcript_hash);
            let expected_binding = hasher.finalize();
            assert_eq!(
                input.report_data[..],
                expected_binding[..],
                "Transcript hash mismatch in compressed quote"
            );
        }
    }

    // 2. Hash the oracle data (SHA-256)
    let mut oracle_hasher = sha2::Sha256::new();
    if let Some(ref data) = input.oracle_data {
        oracle_hasher.update(data);
    }
    let oracle_payload_hash: [u8; 32] = oracle_hasher.finalize().into();

    let vai_output = input.vai_data.map(|v| VaiOutput {
        model_id: v.model_id,
        input_hash: v.input_hash,
        output_hash: v.output_hash,
        verified_at_secs: 0, // In production, extract from quote timestamp
    });

    // The prover supplies every input above, so a proof of the binding alone says
    // nothing about a TEE: anyone can compute it. Both flags must stay false
    // until this guest verifies the quote itself, up to a pinned vendor root and
    // with signed TCB data, and checks that the quote carries `report_data`.
    let quote_verified = false;

    let output = ZkOutput {
        mode: input.mode,
        transcript_hash: input.transcript_hash,
        is_valid: quote_verified,
        oracle_payload_hash,
        vai_output,
        dcap_verified: quote_verified,
        iat: 0, // the guest has no trusted clock
    };

    let output_bytes = postcard::to_allocvec(&output).expect("failed to serialize output");
    env::commit(&output_bytes);
}
