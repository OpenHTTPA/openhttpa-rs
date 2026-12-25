// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

import { test, expect } from '@playwright/test';

/**
 * E2E test suite for OpenHTTPA Attestation.
 *
 * Verifies that the browser client can successfully perform the OpenHTTPA handshake
 * with the server and that the server provides valid hardware attestation quotes.
 */
test.describe('OpenHTTPA Handshake & Attestation', () => {
  test.beforeEach(async ({ page }) => {
    // Navigate to the dashboard or main page
    await page.goto('/');
  });

  test('completes a handshake and shows the evidence it received', async ({ page, request }) => {
    const { is_mock: isMock, tee_type: teeType } = await (await request.get('/api/status')).json();
    await page.locator('#btn-wasm').click();
    await expect(page.locator('#wasm-status')).toHaveText('Session ready', { timeout: 30000 });
    await expect(page.locator('#session-status')).toHaveText('Connected');
    await expect(page.locator('#tee-type')).toHaveText(process.env.EXPECTED_TEE_TYPE || teeType);

    // This page cannot check a quote, so it must never call one verified.
    await expect(page.locator('#attestation-status')).toHaveText(
      isMock ? 'Evidence is simulated' : 'Evidence not checked by this page',
    );
    await page.getByText('Raw evidence').click();
    await expect(page.locator('.raw-quote').first()).toBeVisible();
  });

  test('shows every quote of a composite CPU+GPU bundle', async ({ page }) => {
    const answer = page.waitForResponse('**/api/attest');
    await page.locator('#btn-wasm').click();
    const { quotes } = await (await answer).json();
    expect(quotes.length).toBeGreaterThan(0);
    await expect(page.locator('.raw-quote')).toHaveText(quotes);
  });

  test('reports a server that cannot produce evidence', async ({ page }) => {
    await page.route('**/api/attest', (route) =>
      route.fulfill({ status: 500, json: { error: 'TEE hardware driver error' } }),
    );
    await page.locator('#btn-wasm').click();
    await expect(page.locator('#session-error')).toContainText('TEE hardware driver error');
    await expect(page.locator('#session-proof')).toBeHidden();
  });

  test('refuses a handshake whose transcript was changed on the way', async ({ page }) => {
    await page.route('**/api/attest', async (route) => {
      const response = await route.fetch();
      const answer = await response.json();
      answer.server_random = '00'.repeat(32);
      await route.fulfill({ response, json: answer });
    });
    await page.locator('#btn-wasm').click();
    await expect(page.locator('#session-error')).toContainText('transcript mismatch');
    await expect(page.locator('#session-proof')).toBeHidden();
  });
});
