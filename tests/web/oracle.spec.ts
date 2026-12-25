// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

import { test, expect, Page } from '@playwright/test';

/** Fail if the Protocol Log contains any error markers. */
async function assertNoProtocolErrors(page: Page) {
  const log = page.locator('#plog');
  const text = await log.innerText();
  const errorMarkers = ['!!', '✗', 'Error:', 'failed:'];
  for (const marker of errorMarkers) {
    if (text.includes(marker)) {
      const lines = text.split('\n');
      const errorLine = lines.find((l) => l.includes(marker));
      throw new Error(`Protocol Log Error Detected: ${errorLine || text}`);
    }
  }
}

// The backend's own health endpoint, as the backend reaches it.
const HEALTH_URL = process.env.ORACLE_TEST_URL ?? 'http://127.0.0.1:8080/health';

test.describe('Confidential Oracle Bridge E2E', () => {
  test.beforeEach(async ({ page, request }) => {
    await request.post('/api/reset');
    await page.goto('/');
  });

  test('Oracle section is visible and has correct elements', async ({ page }) => {
    const section = page.locator('#oracle-bridge');
    await expect(section).toBeVisible();
    await expect(section.locator('h2')).toHaveText(/Confidential Oracle Bridge/i);
    await expect(page.locator('#oracle-url')).toBeVisible();
    await expect(page.getByRole('button', { name: /fetch and sign/i })).toBeVisible();
  });

  test('Successful Oracle Fetch and Proof', async ({ page }) => {
    // 1. Establish OpenHTTPA session via AtHS (Wasm)
    await page.locator('#btn-wasm').click();
    await expect(page.locator('#wasm-status')).toContainText(/Session ready/i, { timeout: 15000 });

    // 2. Use a local URL for reliability in CI/Docker environments
    const urlInput = page.locator('#oracle-url');
    await urlInput.fill(HEALTH_URL);

    // 3. Perform Oracle Fetch
    await page.getByRole('button', { name: /fetch and sign/i }).click();

    // 4. Verify Response and UI Status
    const output = page.locator('#oracle-output');
    await expect(output).toContainText(/status/i, { timeout: 20000 });
    await expect(output).toContainText(/ok/i);

    // Verify TEE verification status
    const teeStatus = page.locator('#oracle-tee-status');
    await expect(teeStatus).toContainText(/quote over this response/i);

    // Verify Bridge status

    // 4. Check Protocol Log for binding proof
    const log = page.locator('#plog');
    await expect(log).toContainText(/POST \/api\/oracle\/fetch/i);
    await expect(log).toContainText(/Oracle fetch complete/i);
    await expect(log).toContainText(/response bound to this session/i);

    await assertNoProtocolErrors(page);
  });

  test('Successful Auto-Handshake and Oracle Fetch', async ({ page }) => {
    // 1. DO NOT run manual handshake. Go straight to fetch.
    const urlInput = page.locator('#oracle-url');
    await urlInput.fill(HEALTH_URL);

    // 2. Perform Oracle Fetch (should trigger ensureSession autonomously)
    await page.getByRole('button', { name: /fetch and sign/i }).click();

    // 3. Verify Log shows auto-handshake
    const log = page.locator('#plog');
    await expect(log).toContainText(/No active session. Auto-initiating AtHS/i, { timeout: 15000 });
    await expect(log).toContainText(/✓ Session ready/i);
    await expect(log).toContainText(/POST \/api\/oracle\/fetch/i);

    // 4. Verify Success
    const output = page.locator('#oracle-output');
    await expect(output).toContainText(/status/i, { timeout: 25000 });

    await assertNoProtocolErrors(page);
  });

  test('Real-World HTTPS Connectivity (Coingecko)', async ({ page }) => {
    // 1. Establish session
    await page.locator('#btn-wasm').click();
    await expect(page.locator('#wasm-status')).toContainText(/Session ready/i, { timeout: 15000 });

    // 2. Use the production Coingecko URL
    const urlInput = page.locator('#oracle-url');
    await urlInput.fill(
      'https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=usd',
    );

    // 3. Perform Oracle Fetch
    await page.getByRole('button', { name: /fetch and sign/i }).click();

    // 4. Verify Success (Coingecko should return bitcoin price)
    const output = page.locator('#oracle-output');
    await expect(output).toContainText(/"bitcoin"/i, { timeout: 30000 });
    await expect(output).toContainText(/"usd"/i);

    // Verify Log shows success
    const log = page.locator('#plog');
    await expect(log).toContainText(/✓ Oracle fetch complete/i);

    await assertNoProtocolErrors(page);
  });

  test('Oracle handles fetch network errors gracefully', async ({ page }) => {
    // 1. Establish session
    await page.locator('#btn-wasm').click();
    await expect(page.locator('#wasm-status')).toContainText(/Session ready/i, { timeout: 15000 });

    // 2. Mock the fetch endpoint to fail
    // Using a more specific glob to ensure interception
    await page.route('**/api/oracle/fetch', async (route) => {
      console.log('[E2E Test] Intercepting /api/oracle/fetch for error test');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          error: 'Failed to fetch data: error sending request for url (https://broken.api)',
        }),
      });
    });

    // 3. Attempt fetch
    page.on('console', (msg) => console.log(`[Browser Console] ${msg.type()}: ${msg.text()}`));
    await page.getByRole('button', { name: /fetch and sign/i }).click();

    // 4. Verify UI shows error
    const log = page.locator('#plog');
    await expect(log).toContainText(/✗ Oracle error: Failed to fetch data/i, { timeout: 15000 });
  });
});
