const { chromium } = require('playwright'),
  assert = require('node:assert/strict')
;(async () => {
  const b = await chromium.launch({
    channel: 'msedge',
    headless: true,
    args: ['--disable-background-networking'],
  })
  try {
    const p = await b.newPage({ viewport: { width: 1440, height: 1010 } })
    const errors = []
    p.on('pageerror', (e) => errors.push(e.message))
    await p.route('**/*', (route) =>
      route.request().url().startsWith('http://127.0.0.1:8000/')
        ? route.continue()
        : route.abort(),
    )
    await p.goto('http://127.0.0.1:8000/')
    await p.waitForSelector('.blip', { timeout: 6000 })
    assert.equal(await p.locator('.blip').count(), 14)
    await p.keyboard.press('/')
    assert.equal(await p.locator('input:focus').count(), 1)
    await p.locator('nav button').first().click()
    await p.locator('.blip').nth(4).press('Enter')
    await p.locator('dialog[open]').waitFor()
    await p.keyboard.press('Escape')
    await p.locator('.charts .link').click()
    await p.waitForSelector('.caption')
    await p.locator('.metrics button').nth(1).click()
    assert.equal(await p.locator('tbody tr').count(), 10)
    await p.locator('input[type=search]').fill('SSH')
    assert.equal(await p.locator('tbody tr').count(), 2)
    await p.locator('nav button').nth(5).click()
    await p.locator('summary').first().click()
    await p.locator('nav button').nth(0).click()
    await p.setViewportSize({ width: 390, height: 844 })
    assert.equal(await p.evaluate(() => document.body.scrollWidth), 390)
    assert.deepEqual(errors, [])
    console.log('Dashboard smoke PASS')
  } finally {
    await b.close()
  }
})()
