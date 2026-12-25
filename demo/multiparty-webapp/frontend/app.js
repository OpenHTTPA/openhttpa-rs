// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

// Everything a server or another visitor sends is shown with textContent, never
// as HTML: the chat room is shared, so its messages are untrusted input.

// Same origin by default; nginx forwards /api to the backend.
const API = window.OpenHTTPA_CONFIG?.backendUrl || '';
// The host the server sees, which the ticket MAC covers.
const HOST = API ? new URL(API).host : window.location.host;

const $ = (id) => document.getElementById(id);
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const message = (e) => e?.message ?? String(e);

let wasm = null;
let session = null;
let pendingSession = null;
let server = { is_mock: true, tee_type: '' };

function add(parent, tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  parent.append(node);
  return node;
}

// ── Protocol log ─────────────────────────────────────────────────────────────

/** @param {'info'|'out'|'in'|'ok'|'err'} kind */
function log(kind, text) {
  add($('plog'), 'div', `entry ${kind}`, text);
  $('plog').scrollTop = $('plog').scrollHeight;
}

// ── Session ──────────────────────────────────────────────────────────────────

async function handshake() {
  if (!wasm) throw new Error('The cryptography module has not loaded. Reload the page.');
  const offer = JSON.parse(wasm.openhttpa_initiate_attest());
  log('info', 'New X25519 key (32 B) and ML-KEM-768 key (1184 B)');
  log('out', '→ POST /api/attest [random, key shares]');

  const response = await fetch(`${API}/api/attest`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(offer),
  });
  if (!response.ok) {
    const text = await response.text();
    let reason = text;
    try {
      reason = JSON.parse(text).error ?? text;
    } catch {
      // Not JSON: the text is the reason.
    }
    throw new Error(reason || `The server answered ${response.status}`);
  }
  const answer = await response.json();
  log('in', `← 200 OK [key share, ${answer.quotes.length} quote(s)]`);

  // Rebuilds the transcript hash from this page's own values, and fails if the
  // server's differs.
  const proof = JSON.parse(wasm.openhttpa_derive_session(JSON.stringify(answer)));
  log('info', 'Transcript hash rebuilt here and equal to the server’s');
  log('info', 'Keys derived: HKDF-SHA384 over the hybrid secret and transcript');
  session = proof;
  showSession(answer);
  return proof;
}

/** The current session, or a new one. Concurrent callers share one handshake. */
async function ensureSession({ renew = false } = {}) {
  if (session && !renew) return session;
  if (!pendingSession) {
    if (!renew) log('info', 'No active session. Auto-initiating AtHS handshake...');
    pendingSession = handshake()
      .then((proof) => {
        $('wasm-status').textContent = 'Session ready';
        $('session-status').textContent = 'Connected';
        $('session-error').hidden = true;
        log('ok', '✓ Session ready');
        return proof;
      })
      .catch((e) => {
        $('wasm-status').textContent = 'No session';
        $('session-error').textContent = `Couldn’t open a session: ${message(e)}`;
        $('session-error').hidden = false;
        log('err', `✗ Handshake failed: ${message(e)}`);
        throw e;
      })
      .finally(() => {
        pendingSession = null;
      });
  }
  return pendingSession;
}

function showSession(answer) {
  $('sp-baseid').textContent = answer.base_id;
  $('sp-suite').textContent = answer.cipher_suite;
  $('sp-thash').textContent = `${answer.transcript_hash.slice(0, 32)}…`;
  $('sp-ttl').textContent = `${Math.round(answer.expires_in / 60)} minutes`;
  $('tee-type').textContent = answer.quote_type;

  $('attestation-status').textContent = server.is_mock
    ? 'Evidence is simulated'
    : 'Evidence not checked by this page';
  $('evidence-note').textContent = server.is_mock
    ? 'This server runs without enclave hardware, so its quotes prove nothing. The keys and encryption are real.'
    : 'Checking a quote needs the vendor’s certificates and an expected measurement. The Rust client does this; this demo page doesn’t.';

  const quotes = $('quote-list');
  quotes.replaceChildren();
  for (const quote of answer.quotes) add(quotes, 'p', 'raw-quote', quote);
  $('session-proof').hidden = false;
}

// ── Trusted requests ─────────────────────────────────────────────────────────

/** Seal `body`, send it, and return the raw response with what opens it. */
async function sendSealed(method, path, body) {
  const { base_id: baseId } = await ensureSession();
  const sealed = JSON.parse(wasm.openhttpa_seal(baseId, body));
  // The ticket proves this page holds the session, and fixes where the request goes.
  const headers = { 'attest-base-id': baseId, host: HOST };
  if (method !== 'GET') headers['content-type'] = 'application/json';
  const ticket = wasm.openhttpa_compute_ticket(
    baseId,
    BigInt(sealed.counter),
    method,
    path,
    null,
    JSON.stringify(headers),
  );
  log('out', `→ ${method} ${path} [request ${sealed.counter}, AEAD-encrypted body]`);

  const response = await fetch(API + path, {
    method,
    headers: {
      'Attest-Base-ID': baseId,
      'Attest-Ticket': ticket,
      ...(method === 'GET' ? {} : { 'Content-Type': 'application/json' }),
    },
    body: method === 'GET' ? undefined : JSON.stringify({ ciphertext: sealed.ciphertext }),
  });
  if (!response.ok) {
    if (response.status === 401) session = null;
    throw new Error((await response.text()) || `The server answered ${response.status}`);
  }
  return { response, baseId, request: BigInt(sealed.counter), ciphertext: sealed.ciphertext };
}

/** Send a sealed request and return the opened JSON reply. */
async function sealedRequest(method, path, body = '') {
  const sent = await sendSealed(method, path, body);
  const reply = await sent.response.json();
  if (reply.error) throw new Error(reply.error);
  log('in', '← 200 OK [AEAD-encrypted body]');
  // Opens only as the answer to this request, not to any other.
  const plaintext = wasm.openhttpa_unseal(
    sent.baseId,
    sent.request,
    BigInt(reply.nonce),
    reply.ciphertext,
  );
  log('ok', '✓ Result received and opened (AES-256-GCM)');
  return { data: JSON.parse(plaintext), sent };
}

/** Run `action` with its button disabled, and report failure in the log. */
function onClick(id, action) {
  $(id).addEventListener('click', () => run($(id), action));
}
async function run(button, action) {
  button.disabled = true;
  try {
    await action();
  } finally {
    button.disabled = false;
  }
}

function outcome(id, text, failed = false) {
  $(id).textContent = text;
  $(id).classList.toggle('failed', failed);
}

// ── Three views of one message ───────────────────────────────────────────────

async function sendView() {
  const text = $('view-input').value.trim();
  if (!text) {
    $('view-input').focus();
    return;
  }
  try {
    const { data, sent } = await sealedRequest(
      'POST',
      '/api/chat',
      JSON.stringify({ model: 'demo', messages: [{ role: 'user', content: text }] }),
    );
    $('view-net-line').textContent = `POST /api/chat to ${HOST}`;
    $('view-net-session').textContent = sent.baseId;
    $('view-net-body').textContent = sent.ciphertext;
    $('view-net-empty').hidden = true;
    $('view-net').hidden = false;
    $('view-tee-reply').textContent = data.choices[0].message.content;
  } catch (e) {
    $('view-tee-reply').textContent = `No reply: ${message(e)}`;
    log('err', `✗ ${message(e)}`);
  }
  $('view-tee-empty').hidden = true;
  $('view-tee').hidden = false;
}

// ── Sum ──────────────────────────────────────────────────────────────────────

async function submitValue() {
  const party = $('party').value;
  const value = Number.parseInt($('value').value, 10);
  if (Number.isNaN(value)) {
    outcome('sub-ok', 'Enter a whole number first.', true);
    log('err', '✗ Payload is empty');
    return;
  }
  try {
    await sealedRequest('POST', '/api/submit', JSON.stringify({ party_id: party, value }));
    outcome('sub-ok', `✓ ${party} submitted ${value}`);
  } catch (e) {
    outcome('sub-ok', `Not submitted: ${message(e)}`, true);
    log('err', `✗ Submit: ${message(e)}`);
  }
}

async function computeSum() {
  try {
    const { data } = await sealedRequest('GET', '/api/result');
    $('sum').textContent = data.sum;
    $('parties').textContent = data.party_count;
    $('quote').textContent = data.attestation_quote;
    $('rpanel').hidden = false;
  } catch (e) {
    outcome('sub-ok', `No result: ${message(e)}`, true);
    log('err', `✗ Result: ${message(e)}`);
  }
}

// ── Tools and agents ─────────────────────────────────────────────────────────

const TOOL_EXAMPLES = {
  secure_sum: '{"precision": 2, "unit": "integer"}',
  secure_average: '{"exclude_outliers": true, "decimal_places": 1}',
  secure_variance: '{"method": "population"}',
  'tools/list': '{}',
};

function prefillTool() {
  $('mcp-args').value = TOOL_EXAMPLES[$('mcp-tool').value];
}

async function callTool() {
  const tool = $('mcp-tool').value;
  let args;
  try {
    args = JSON.parse($('mcp-args').value);
  } catch {
    const empty = !$('mcp-args').value.trim();
    outcome(
      'mcp-status',
      empty ? 'Enter the arguments first.' : 'The arguments aren’t valid JSON.',
      true,
    );
    log('err', empty ? '✗ Payload is empty' : '✗ Invalid JSON arguments');
    return;
  }
  const id = crypto.randomUUID();
  const call =
    tool === 'tools/list'
      ? { jsonrpc: '2.0', id, method: 'tools/list' }
      : { jsonrpc: '2.0', id, method: 'tools/call', params: { name: tool, arguments: args } };
  try {
    const { data } = await sealedRequest('POST', '/api/mcp', JSON.stringify(call));
    if (data.id !== id) throw new Error('the reply belongs to a different call');
    $('mcp-result').textContent = JSON.stringify(data, null, 2);
    $('mcp-res-panel').hidden = false;
    if (data.error) throw new Error(data.error.message);
    outcome('mcp-status', `✓ ${tool} answered`);
    log('ok', `✓ MCP call successful (${tool})`);
  } catch (e) {
    outcome('mcp-status', `Call not completed: ${message(e)}`, true);
    log('err', `✗ MCP: ${message(e)}`);
  }
}

async function sendAgentMessage() {
  let payload;
  try {
    payload = JSON.parse($('a2a-payload').value);
  } catch {
    outcome('a2a-status', '');
    log('err', '✗ Invalid A2A Payload JSON');
    return;
  }
  try {
    const body = JSON.stringify({ type: $('a2a-type').value, payload });
    const { data } = await sealedRequest('POST', '/api/a2a', body);
    outcome('a2a-status', `✓ Message sent: ${data.status}`);
    log('ok', `✓ A2A Message delivered: ${data.response}`);
  } catch (e) {
    outcome('a2a-status', `Not sent: ${message(e)}`, true);
    log('err', `✗ A2A: ${message(e)}`);
  }
}

// ── Streaming ────────────────────────────────────────────────────────────────

const FRAME_HEADER = 12;

/** Split a byte stream into whole frames: 1 bit last, 31 bits length, 8 bytes counter. */
async function* frames(body) {
  const reader = body.getReader();
  let buffer = new Uint8Array(0);
  for (;;) {
    while (buffer.length >= FRAME_HEADER) {
      const word = new DataView(buffer.buffer, buffer.byteOffset, 4).getUint32(0);
      const end = FRAME_HEADER + (word & 0x7fffffff);
      if (buffer.length < end) break;
      yield buffer.slice(0, end);
      buffer = buffer.slice(end);
    }
    const { done, value } = await reader.read();
    if (done) return;
    const joined = new Uint8Array(buffer.length + value.length);
    joined.set(buffer);
    joined.set(value, buffer.length);
    buffer = joined;
  }
}

function showFrame(frame, token) {
  const row = add($('stream-metrics'), 'div', 'frame');
  add(row, 'span', 'frame-bar');
  add(row, 'span', 'frame-text', token);
  add(row, 'span', '', `${frame.length} B`);
  $('stream-metrics').scrollTop = $('stream-metrics').scrollHeight;
}

async function streamReply() {
  const prompt = $('stream-chat-input').value.trim();
  if (!prompt) return;
  $('stream-chat-output').textContent = '';
  $('stream-metrics').replaceChildren();
  try {
    const body = { model: 'demo', messages: [{ role: 'user', content: prompt }], stream: true };
    const sent = await sendSealed('POST', '/api/chat', JSON.stringify(body));
    let chain = '00'.repeat(48);
    let ended = false;
    let pending = ''; // a line can continue in the next frame
    for await (const frame of frames(sent.response.body)) {
      if (ended) throw new Error('data after the end of the stream');
      const opened = wasm.openhttpa_unseal_chunk(sent.baseId, sent.request, frame, chain);
      chain = opened.get('next_hash');
      ended = opened.get('last');
      const lines = (pending + opened.get('plaintext')).split('\n');
      pending = lines.pop();
      const text = lines.map((line) => JSON.parse(line).choices[0].delta.content).join('');
      $('stream-chat-output').textContent += text;
      showFrame(frame, text || 'filler');
    }
    if (!ended) throw new Error('the reply was cut short');
    log('ok', '✓ Streaming complete, end of stream authenticated');
  } catch (e) {
    add($('stream-metrics'), 'p', 'outcome failed', `Stream stopped: ${message(e)}`);
    log('err', `✗ Stream: ${message(e)}`);
  }
}

// ── WebSocket ────────────────────────────────────────────────────────────────

let ws = null;

function setWsOpen(open, status) {
  $('ws-status-text').textContent = status;
  $('btn-ws-connect').disabled = false;
  $('btn-ws-connect').textContent = open ? 'Reconnect' : 'Connect';
  for (const id of ['ws-input', 'btn-ws-send', 'btn-ws-send-bin', 'btn-ws-stop']) {
    $(id).disabled = !open;
  }
}

function showWsMessage(sender, text) {
  const row = add($('ws-log'), 'div');
  add(row, 'span', 'who', `[${sender}] `);
  add(row, 'span', '', text);
  $('ws-log').scrollTop = $('ws-log').scrollHeight;
}

async function connectWs() {
  const previous = ws;
  ws = null;
  previous?.socket.close();
  $('btn-ws-connect').disabled = true;
  $('ws-status-text').textContent = 'Opening session…';
  try {
    const { base_id: baseId } = await ensureSession();
    const url = `${(API || window.location.origin).replace(/^http/, 'ws')}/api/ws`;
    // Fresh keys for this connection, and a ticket that proves the session.
    const protocols = wasm.openhttpa_ws_open(baseId, '/api/ws', undefined, new URL(url).host);
    log('out', `→ WS ${url}`);

    const socket = new WebSocket(url, protocols);
    ws = { socket, baseId, closedHere: false };
    const current = ws;
    socket.binaryType = 'arraybuffer';
    // A socket that has been replaced no longer speaks for the page.
    socket.onopen = () => {
      if (ws !== current) return;
      setWsOpen(true, 'Connected (Secure)');
      log('ok', '✓ WebSocket connected & upgraded');
    };
    socket.onmessage = ({ data }) => {
      if (ws !== current) return;
      try {
        // One frame carries any number of messages, or only filler.
        for (const text of wasm.openhttpa_unseal_ws(baseId, new Uint8Array(data))) {
          showWsMessage('Server', text);
        }
      } catch (e) {
        log('err', `✗ WebSocket frame rejected: ${message(e)}`);
        socket.close();
      }
    };
    socket.onclose = () => {
      if (ws !== current) return;
      ws = null;
      setWsOpen(false, 'Disconnected');
      if (current.closedHere) log('info', 'Connection closed by user');
      else log('err', '✗ WebSocket closed by the server or the network');
    };
  } catch (e) {
    setWsOpen(false, 'Not connected');
    log('err', `✗ WebSocket: ${message(e)}`);
  }
}

function sendWs(frame, shown) {
  ws.socket.send(frame);
  showWsMessage('You', shown);
  log('out', `→ WS Send [AEAD: ${frame.length} B]`);
}

function sendWsText() {
  const text = $('ws-input').value;
  if (!text || ws?.socket.readyState !== WebSocket.OPEN) return;
  sendWs(wasm.openhttpa_seal_ws(ws.baseId, text), text);
  $('ws-input').value = '';
}

function sendWsBytes() {
  if (ws?.socket.readyState !== WebSocket.OPEN) return;
  const bytes = Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8);
  sendWs(wasm.openhttpa_seal_ws_binary(ws.baseId, bytes), '8 bytes: 0102030405060708');
}

function closeWs() {
  if (!ws) return;
  ws.closedHere = true;
  ws.socket.close();
}

// ── Oracle ───────────────────────────────────────────────────────────────────

async function fetchOracle() {
  $('oracle-output').textContent = 'Fetching…';
  $('oracle-panel').hidden = false;
  $('oracle-facts').hidden = true;
  try {
    const body = JSON.stringify({ url: $('oracle-url').value });
    const { data } = await sealedRequest('POST', '/api/oracle/fetch', body);
    if (data.error) throw new Error(data.error);
    const text = new TextDecoder().decode(new Uint8Array(data.data));
    try {
      $('oracle-output').textContent = JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      $('oracle-output').textContent = text;
    }
    $('oracle-tee-status').textContent = server.is_mock
      ? 'Simulated quote over this response'
      : `${data.quote_type} quote over this response, not checked by this page`;
    $('oracle-zk-status').textContent = data.zk_receipt
      ? 'Received, not checked by this page'
      : 'None: this server has no prover';
    $('oracle-facts').hidden = false;
    log('ok', '✓ Oracle fetch complete, response bound to this session');
  } catch (e) {
    $('oracle-output').textContent = `Not fetched: ${message(e)}`;
    log('err', `✗ Oracle error: ${message(e)}`);
  }
}

// ── Agent mesh ───────────────────────────────────────────────────────────────

async function runSwarm() {
  const steps = $('swarm-log');
  steps.replaceChildren();
  steps.hidden = false;
  $('swarm-metrics').hidden = false;
  $('prov-chain-view').hidden = true;
  $('swarm-agent-count').textContent = '0';
  $('swarm-progress-text').textContent = '0%';
  try {
    const response = await fetch(`${API}/api/swarm/simulate`, { method: 'POST' });
    if (!response.ok) throw new Error(`The server answered ${response.status}`);
    const report = await response.json();
    let agents = 0;
    for (const [i, line] of report.logs.entries()) {
      await delay(120);
      add(steps, 'div', '', line);
      steps.scrollTop = steps.scrollHeight;
      if (line.startsWith('Registered')) $('swarm-agent-count').textContent = String(++agents);
      $('swarm-progress-text').textContent = `${Math.round(((i + 1) / report.logs.length) * 100)}%`;
    }
    showChain(report.provenance);
  } catch (e) {
    add(steps, 'div', 'outcome failed', `Simulation stopped: ${message(e)}`);
  }
}

function showChain(chain) {
  $('prov-chain-view').replaceChildren();
  for (const agent of chain) {
    const node = add($('prov-chain-view'), 'li', 'prov-node');
    add(node, 'div', 'prov-agent-name', agent.name);
    add(node, 'div', 'prov-quote-status', agent.last_quote ? 'Simulated quote' : 'No quote');
  }
  $('prov-chain-view').hidden = chain.length === 0;
}

// ── Start ────────────────────────────────────────────────────────────────────

async function showServer() {
  const marker = $('tee-status-marker');
  try {
    const response = await fetch(`${API}/api/status`);
    if (!response.ok) throw new Error();
    server = await response.json();
    marker.classList.toggle('simulated', server.is_mock);
    marker.textContent = server.is_mock
      ? 'Simulated: this server has no enclave hardware. The encryption is real.'
      : `Reports ${server.tee_type} hardware. This page doesn’t check the quote.`;
  } catch {
    marker.textContent = 'The demo server isn’t answering. Try again in a moment.';
  }
}

async function loadWasm() {
  try {
    const module = await import('./wasm/openhttpa_wasm.js');
    await module.default();
    wasm = module;
    $('wasm-status').textContent = 'No session yet';
    log('info', 'Cryptography module loaded');
  } catch (e) {
    $('wasm-status').textContent = 'Cryptography module didn’t load';
    log('err', `✗ Cryptography module didn’t load: ${message(e)}`);
  }
}

$('log-backend-url').textContent = API || window.location.origin;
$('view-form').addEventListener('submit', (event) => {
  event.preventDefault();
  run($('btn-view-send'), sendView);
});
$('ws-form').addEventListener('submit', (event) => {
  event.preventDefault();
  sendWsText();
});
onClick('btn-wasm', () => ensureSession({ renew: true }).catch(() => {}));
onClick('btn-submit', submitValue);
onClick('btn-sum', computeSum);
onClick('btn-stream', streamReply);
onClick('btn-mcp', callTool);
onClick('btn-a2a', sendAgentMessage);
onClick('btn-oracle-fetch', fetchOracle);
onClick('btn-swarm-sim', runSwarm);
$('btn-ws-connect').addEventListener('click', connectWs);
$('btn-ws-send-bin').addEventListener('click', sendWsBytes);
$('btn-ws-stop').addEventListener('click', closeWs);
$('btn-clear').addEventListener('click', () => $('plog').replaceChildren());
$('mcp-tool').addEventListener('change', prefillTool);
prefillTool();
// Status first, so a session never opens with an unknown server.
await showServer();
await loadWasm();
