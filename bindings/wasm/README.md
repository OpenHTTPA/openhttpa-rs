# openhttpa-wasm — Browser bindings

WebAssembly bindings for [OpenHTTPA](../../README.md) built with [wasm-pack](https://rustwasm.github.io/wasm-pack/).

These bindings allow web browsers to perform the full `OpenHTTPA` protocol stack — including hybrid post-quantum cryptography and TEE attestation verification — natively in the client.

## Prerequisites

| Tool      | Min version | Install                                                           |
| --------- | ----------- | ----------------------------------------------------------------- |
| Rust      | 1.88        | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| wasm-pack | 0.12        | `cargo install wasm-pack`                                         |

## Build

```bash
# From this directory (bindings/wasm)
wasm-pack build --target web
```

This produces a `pkg/` directory containing the compiled `.wasm` binary and a generated JavaScript glue layer.

## Usage in the Browser

```javascript
import init, {
  openhttpa_initiate_attest,
  openhttpa_derive_session,
  openhttpa_seal_with_ahl,
  openhttpa_unseal,
  openhttpa_ws_open,
  openhttpa_seal_ws,
  openhttpa_unseal_ws,
} from './pkg/openhttpa_wasm.js';

async function run() {
  await init(); // Initialize the Wasm module

  // 1. Initiate attestation (Client keygen)
  const clientMaterial = JSON.parse(openhttpa_initiate_attest());

  // 2. Perform server-side handshake (fetch /api/attest)
  const resp = await fetch('/api/attest', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(clientMaterial),
  });
  const serverParams = await resp.json();

  // 3. Derive session keys
  const sessionProof = JSON.parse(openhttpa_derive_session(JSON.stringify(serverParams)));
  const baseId = sessionProof.base_id;

  // 4. Send encrypted request (TrR). The ticket covers the method, path,
  //    query and host, so give the real ones.
  const headers = { 'attest-base-id': baseId, host: location.host };
  const sealed = JSON.parse(
    openhttpa_seal_with_ahl(
      baseId,
      JSON.stringify({ action: 'secure_action', value: 42 }),
      'POST',
      '/api/submit',
      undefined, // query string
      JSON.stringify(headers),
    ),
  );

  const trrResp = await fetch('/api/submit', {
    method: 'POST',
    headers: {
      'Attest-Base-ID': baseId,
      'Attest-Ticket': sealed.ticket,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ ciphertext: sealed.ciphertext }),
  });

  // 5. Unseal the response to this request
  const { nonce, ciphertext } = await trrResp.json();
  const resultJson = openhttpa_unseal(baseId, BigInt(sealed.counter), BigInt(nonce), ciphertext);
  console.log('Decrypted result:', JSON.parse(resultJson));

  // 6. Open an attested WebSocket. Call openhttpa_ws_open again for each one.
  const ws = new WebSocket(
    `wss://${location.host}/ws`,
    openhttpa_ws_open(baseId, '/ws', undefined, location.host),
  );
  ws.binaryType = 'arraybuffer';
  ws.onopen = () => ws.send(openhttpa_seal_ws(baseId, 'hello'));
  ws.onmessage = (e) => {
    // A frame holds any number of messages. Many hold none, to hide the timing.
    for (const text of openhttpa_unseal_ws(baseId, new Uint8Array(e.data))) console.log(text);
  };
}
```

The browser can't check the TEE quote by itself. `openhttpa_derive_session` returns it in `quotes`; have
it verified before you trust the server.

## API reference

| Function                                                                         | Description                                                                              |
| -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `openhttpa_initiate_attest()`                                                    | Generates ephemeral client keys and a random nonce. Returns a JSON string.               |
| `openhttpa_derive_session(server_json)`                                          | Derives the session keys from the server's handshake response. Returns session metadata. |
| `openhttpa_seal_with_ahl(base_id, plaintext, method, path, query, headers_json)` | Encrypts a request. Returns `{ ciphertext, counter, ticket }`.                           |
| `openhttpa_seal(base_id, plaintext)`                                             | Encrypts only. Get the ticket from `openhttpa_compute_ticket`.                           |
| `openhttpa_unseal(base_id, request, nonce, ciphertext)`                          | Decrypts the response to the request with counter `request`.                             |
| `openhttpa_seal_chunk(...)`, `openhttpa_unseal_chunk(...)`                       | One frame of a stream. A response is complete only after a frame with `last`.            |
| `openhttpa_ws_open(base_id, path, query, host)`                                  | Prepares a WebSocket and returns the subprotocols to open it with.                       |
| `openhttpa_seal_ws(base_id, text)`, `openhttpa_seal_ws_binary(base_id, bytes)`   | Encrypts a WebSocket message.                                                            |
| `openhttpa_unseal_ws(base_id, frame)`                                            | Returns the messages in a frame, often none. Fails if one was dropped or reordered.      |

## Why Wasm?

By running the protocol in Wasm, the browser performs its own attestation verification and key agreement. This ensures that even if the host machine's OS or browser is compromised, the session keys (derived via hybrid PQC) never leave the Wasm memory space in a way that allows easy interception of the confidential tunnel established with the TEE.
