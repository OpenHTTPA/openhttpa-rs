// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

use crate::types::{McpRequest, McpResponse};
use openhttpa_client::OpenHttpaClient;
use serde_json::{Value, json};
use thiserror::Error;

// MED-06: non_exhaustive prevents breaking changes when new variants are added.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum McpClientError {
    #[error("OPENHTTPA error: {0}")]
    OpenHttpa(String),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("MCP error: {0}")]
    Protocol(String),
}

/// A confidential MCP client that communicates over `OpenHTTPA`.
#[derive(Clone)]
pub struct OpenHttpaMcpClient {
    client: OpenHttpaClient,
}

impl OpenHttpaMcpClient {
    /// Create a new MCP client.
    ///
    /// # Errors
    /// Returns Err if the URL is invalid.
    pub fn new(server_url: &str) -> Result<Self, McpClientError> {
        let uri: http::Uri = server_url
            .parse()
            .map_err(|e: http::uri::InvalidUri| McpClientError::Protocol(e.to_string()))?;
        let client = OpenHttpaClient::builder()
            .server_uri(uri)
            .require_preflight(true)
            .try_build()
            .map_err(|e| McpClientError::OpenHttpa(e.to_string()))?;

        Ok(Self { client })
    }

    /// Create a new MCP client that verifies the server's attestation with `verifier`.
    ///
    /// # Errors
    /// Returns an error if the URL is invalid or the client cannot be built.
    pub fn new_with_verifier(
        server_url: &str,
        verifier: std::sync::Arc<dyn openhttpa_attestation::QuoteVerifier>,
    ) -> Result<Self, McpClientError> {
        let uri: http::Uri = server_url
            .parse()
            .map_err(|e: http::uri::InvalidUri| McpClientError::Protocol(e.to_string()))?;
        let client = OpenHttpaClient::builder()
            .server_uri(uri)
            .verifier(verifier)
            .require_preflight(true)
            .try_build()
            .map_err(|e| McpClientError::OpenHttpa(e.to_string()))?;
        Ok(Self { client })
    }

    /// Create a new MCP client from an existing OPENHTTPA client.
    #[must_use]
    pub const fn new_from_client(client: OpenHttpaClient) -> Self {
        Self { client }
    }

    /// Perform a confidential MCP call.
    ///
    /// # Errors
    /// Returns Err if the handshake or trusted request fails.
    pub async fn call(&self, method: &str, params: Option<Value>) -> Result<Value, McpClientError> {
        let request_id = json!(uuid::Uuid::new_v4().to_string());
        let mcp_req = McpRequest::new(request_id.clone(), method, params);

        let body = serde_json::to_vec(&mcp_req)?;

        // Ensure session and perform trusted request
        let session = self
            .client
            .attest_handshake()
            .await
            .map_err(|e| McpClientError::OpenHttpa(e.to_string()))?;
        let response_bytes = self
            .client
            .trusted_request(&session, "POST", "/api/mcp", &body)
            .await
            .map_err(|e| McpClientError::OpenHttpa(e.to_string()))?;

        let response: McpResponse = serde_json::from_slice(&response_bytes)?;
        if response.id != request_id {
            return Err(McpClientError::Protocol(
                "the response answers a different request".to_owned(),
            ));
        }

        if let Some(error) = response.error {
            return Err(McpClientError::Protocol(error.message));
        }

        Ok(response.result.unwrap_or(Value::Null))
    }

    /// List available tools on the confidential server.
    ///
    /// # Errors
    /// Returns Err if the call fails.
    pub async fn list_tools(&self) -> Result<Value, McpClientError> {
        self.call("tools/list", None).await
    }

    /// Call a specific tool.
    ///
    /// # Errors
    /// Returns Err if the call fails.
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, McpClientError> {
        self.call(
            "tools/call",
            Some(json!({ "name": name, "arguments": arguments })),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        not(debug_assertions),
        ignore = "release builds refuse simulated hardware"
    )]
    fn new_with_valid_url_succeeds() {
        let result = OpenHttpaMcpClient::new_with_verifier(
            "http://127.0.0.1:8080",
            std::sync::Arc::new(openhttpa_attestation::MockVerifier::default()),
        );
        assert!(result.is_ok());
    }

    #[test]
    #[cfg_attr(
        not(debug_assertions),
        ignore = "release builds refuse simulated hardware"
    )]
    fn new_from_client_constructs() {
        let client = openhttpa_client::OpenHttpaClient::builder()
            .server_uri("http://127.0.0.1:8080".parse().unwrap())
            .verifier(std::sync::Arc::new(
                openhttpa_attestation::MockVerifier::default(),
            ))
            .build();
        let _mcp = OpenHttpaMcpClient::new_from_client(client);
        // Should not panic
    }

    #[test]
    fn mcp_client_error_open_httpa_display() {
        let e = McpClientError::OpenHttpa("handshake failed".to_owned());
        assert!(e.to_string().contains("handshake failed"));
    }

    #[test]
    fn mcp_client_error_protocol_display() {
        let e = McpClientError::Protocol("method not found".to_owned());
        assert!(e.to_string().contains("method not found"));
    }

    #[test]
    fn mcp_client_error_serde_display() {
        // Trigger a serde error by constructing one via the From impl
        let serde_err = serde_json::from_str::<serde_json::Value>("invalid").unwrap_err();
        let e: McpClientError = serde_err.into();
        assert!(e.to_string().contains("Serialization error"));
    }
}
