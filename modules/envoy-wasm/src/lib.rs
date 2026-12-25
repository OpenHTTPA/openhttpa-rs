#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]
use log::info;
use proxy_wasm::traits::*;
use proxy_wasm::types::*;

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Trace);
    proxy_wasm::set_http_context(|context_id, _| -> Box<dyn HttpContext> {
        Box::new(OpenHttpaFilter { context_id })
    });
}}

struct OpenHttpaFilter {
    context_id: u32,
}

impl Context for OpenHttpaFilter {}

impl HttpContext for OpenHttpaFilter {
    fn on_http_request_headers(&mut self, _: usize, _: bool) -> Action {
        let versions = self.get_http_request_header("Attest-Versions");
        let detected = versions.as_deref().is_some_and(process_openhttpa_headers);
        if detected {
            info!("[{}] OpenHTTPA request", self.context_id);
        }
        // A hint for routing, not proof of attestation. Also overwrites a value
        // sent by the client.
        self.set_http_request_header("X-OpenHTTPA-Proxied", detected.then_some("true"));
        Action::Continue
    }

    fn on_http_response_headers(&mut self, _: usize, _: bool) -> Action {
        Action::Continue
    }
}

fn process_openhttpa_headers(versions: &str) -> bool {
    versions.contains("openhttpa") || versions.contains("httpa/1") || versions.contains("1.0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_openhttpa_headers() {
        assert!(process_openhttpa_headers("1.0, 1.1"));
        assert!(!process_openhttpa_headers("2.0"));

        // Edge cases
        assert!(!process_openhttpa_headers(""));
        assert!(!process_openhttpa_headers("   "));
        // Very large or weird payload
        let large_payload = "1.0".repeat(1000);
        assert!(process_openhttpa_headers(&large_payload));
    }
}
