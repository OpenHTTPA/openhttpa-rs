// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

import { test, expect } from '@playwright/test';
import { randomBytes } from 'crypto';

/** Generate a hex string of `byteLen` random bytes. */
function randHex(byteLen: number): string {
  return randomBytes(byteLen).toString('hex');
}

/** A "valid" (all-zero) ML-KEM-768 public key for testing. */
const MOCK_MLKEM_PK = '00'.repeat(1184);

test.describe('HTTPA/3 0-RTT Resumption', () => {
  // The full 0-RTT flow is covered by tests/integration/tests/rtt0_e2e.rs. Here:
  // knowing a session ID, which is sent in the clear, gets an outsider nothing.
  test('a session ID alone gets neither a resumption ticket nor data', async ({ request }) => {
    const hres = await request.post('/api/attest', {
      data: {
        client_random: randHex(32),
        client_challenge: randHex(48),
        ecdhe_public: randHex(32),
        mlkem_public: MOCK_MLKEM_PK,
      },
    });
    expect(hres.ok()).toBeTruthy();
    const { base_id } = await hres.json();

    const bare = await request.post('/api/ticket', { headers: { 'Attest-Base-ID': base_id } });
    expect(bare.status()).toBe(401);

    // nonce (u64) || mode 0 (1-RTT) || MAC (48)
    const forged = Buffer.concat([Buffer.from('000000000000000100', 'hex'), Buffer.alloc(48)]);
    const res = await request.get('/api/result', {
      headers: { 'Attest-Base-ID': base_id, 'Attest-Ticket': forged.toString('base64') },
    });
    expect(res.status()).toBe(401);
  });

  test('0-RTT Resumption REJECTS invalid ticket', async ({ request }) => {
    const invalidTicket = '00'.repeat(100);
    const res = await request.get('/api/result', {
      headers: {
        'Attest-Ticket-Resumption': invalidTicket,
        'Attest-Base-ID': '00000000-0000-0000-0000-000000000000',
      },
    });
    // Should fail with 401 or 403 (session not found or unauthorized)
    expect([401, 403]).toContain(res.status());
  });
});
