// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)

import { test, expect } from '@playwright/test';

test.describe('Strict Security, Layout & Ecosystem Audit', () => {
  test('zero console errors, zero 404s, single footer, Xaitee adoption, and public boundary', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const failedRequests: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (res) => {
      if (res.status() >= 400 && !res.url().includes('/api/')) {
        failedRequests.push(`${res.status()} ${res.url()}`);
      }
    });

    await page.goto('/', { waitUntil: 'networkidle' });

    // 1. Exactly one consolidated footer
    await expect(page.locator('footer')).toHaveCount(1);
    await expect(page.locator('footer.main-footer')).toBeVisible();

    // 2. Xaitee production integration callout & footer link
    const eco = page.locator('#ecosystem-adoption');
    await expect(eco).toBeVisible();
    const xaiteeLink = eco.locator('a[href="https://xaitee.com"]');
    await expect(xaiteeLink).toBeVisible();
    await expect(xaiteeLink).toHaveAttribute('target', '_blank');
    await expect(xaiteeLink).toHaveAttribute('rel', /noopener/);

    // 3. Up-to-date standards & PQC/P-256 resilience claims
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).toContain('ML-KEM-768');
    expect(bodyText).toContain('ML-DSA-65');
    expect(bodyText).toContain('RFC 9651');
    expect(bodyText).toContain('Xaitee');
    expect(bodyText).not.toContain('blob/openhttpa/');

    // 4. Public boundary guard: no unreleased private sibling repo names
    expect(bodyText).not.toContain('ohmp-rs');
    expect(bodyText).not.toContain('openhttpa-proxy-rs');

    // 5. No console/page errors or static 404s
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(failedRequests).toEqual([]);
  });

  for (const vp of [
    { name: 'desktop', width: 1440, height: 900 },
    { name: 'tablet', width: 768, height: 1024 },
    { name: 'mobile', width: 390, height: 844 },
  ]) {
    test(`no horizontal overflow on ${vp.name} (${vp.width}x${vp.height})`, async ({ page }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.goto('/', { waitUntil: 'networkidle' });

      const { docWidth, scrollWidth } = await page.evaluate(() => ({
        docWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));

      expect(
        scrollWidth,
        `Horizontal overflow detected on ${vp.name}: scrollWidth=${scrollWidth} > clientWidth=${docWidth}`,
      ).toBeLessThanOrEqual(docWidth + 2);
    });
  }
});
