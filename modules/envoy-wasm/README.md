# OpenHTTPA Envoy WASM Filter

This proxy-wasm module allows Envoy (or any proxy-wasm compatible proxy like Istio/Linkerd) to recognize OpenHTTPA requests at the edge.

The filter sets `X-OpenHTTPA-Proxied: true` on requests that carry `Attest-Versions`. It is a routing hint: the filter holds no session keys and verifies nothing. Handshakes, tickets and bodies are checked by the attested server behind Envoy.

## Build Instructions

To build the WASM module, ensure you have the `wasm32-wasi` target installed:

```bash
rustup target add wasm32-wasi
cargo build --target wasm32-wasi --release
```

The resulting module will be located at `target/wasm32-wasi/release/envoy_wasm.wasm`.

## Deployment

Refer to `example-envoy.yaml` for a complete Envoy configuration. Run Envoy with:

```bash
envoy -c example-envoy.yaml
```
