// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

import { expect, test } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.goto('/');
});

test('the proxy view is what the network carried, and holds no plaintext', async ({ page }) => {
  const secret = 'Patient 4417 has a penicillin allergy';
  await page.locator('#view-input').fill(secret);
  const sent = page.waitForRequest('**/api/chat');
  await page.getByRole('button', { name: 'Send sealed' }).click();

  const body = (await sent).postData() ?? '';
  expect(body).not.toContain('Patient');
  await expect(page.locator('#view-net-body')).toHaveText(JSON.parse(body).ciphertext);
  await expect(page.locator('#view-tee-reply')).toContainText(secret, { timeout: 15000 });
});

test('streamed frames all have the same length', async ({ page }) => {
  await page.getByRole('button', { name: 'Stream reply' }).click();
  await expect(page.locator('#plog')).toContainText('Streaming complete', { timeout: 25000 });
  const sizes = await page.locator('.frame span:last-child').allTextContents();
  expect(sizes.length).toBeGreaterThan(1);
  expect(new Set(sizes).size).toBe(1);
});

test('messages from other visitors are shown as text, not HTML', async ({ page, context }) => {
  const other = await context.newPage();
  await other.goto('/');
  for (const p of [page, other]) {
    await p.locator('#btn-ws-connect').click();
    await expect(p.locator('#ws-status-text')).toHaveText('Connected (Secure)', { timeout: 20000 });
  }
  const attack = '<img src=x onerror="document.title=\'owned\'">';
  await other.locator('#ws-input').fill(attack);
  await other.locator('#btn-ws-send').click();
  await expect(page.locator('#ws-log')).toContainText(attack);
  await expect(page.locator('#ws-log img')).toHaveCount(0);
  await expect(page).not.toHaveTitle('owned');
});
