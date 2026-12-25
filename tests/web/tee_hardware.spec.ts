// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

import { test, expect } from '@playwright/test';

/**
 * Verification suite for TEE Hardware Attestation UI reporting.
 */
test.describe('TEE Hardware Attestation Status', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/');
  });

  test('displays verified banner when running in Hardware mode (tdx)', async ({ page }) => {
    // Mock the status to return a real TEE type
    await page.route('**/api/status', (route) => {
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          tee_type: 'tdx',
          is_mock: false,
          registry_size: 10,
          party_count: 3,
        }),
      });
    });

    await page.goto('/');

    const marker = page.locator('#tee-status-marker');
    await expect(marker).toBeVisible();
    await expect(marker).toContainText('doesn’t check the quote');
    await expect(marker).toContainText(/tdx/i);
  });

  test('session proof displays correct TEE hardware type after handshake', async ({ page }) => {
    await page.route('**/api/status', (route) => {
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          tee_type: 'tdx',
          is_mock: false,
          registry_size: 10,
          party_count: 3,
        }),
      });
    });

    await page.goto('/');

    await page.locator('#btn-wasm').click();
    await expect(page.locator('#attestation-status')).toHaveText(
      'Evidence not checked by this page',
    );
    await expect(page.locator('#tee-type')).toContainText(/tdx/i);
  });
});
