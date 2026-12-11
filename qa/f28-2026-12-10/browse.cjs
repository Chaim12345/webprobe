const { chromium } = require('/usr/local/lib/node_modules/@playwright/cli/node_modules/playwright-core');
const BASE = 'http://127.0.0.1:18793/f28drivekey';
const OUT = process.argv[2];
(async () => {
  const b = await chromium.launch({ executablePath: '/usr/local/bin/chromium', args: ['--no-sandbox'] });
  const ctx = await b.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
  const pg = await ctx.newPage();
  await pg.goto(BASE + '/v0.1/dashboard');
  await pg.waitForSelector('#issue-list li.issue', { timeout: 30000 });
  await pg.screenshot({ path: OUT + '/wp-f28-mobile-list.png', fullPage: true });
  console.log('list', JSON.stringify(await pg.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: innerWidth, note: document.getElementById('snapshot-note').textContent, n: document.querySelectorAll('#issue-list li.issue').length }))));
  await pg.locator('#issue-list li.issue').first().click();
  await pg.waitForFunction(() => document.getElementById('detail-body').textContent.length > 20, null, { timeout: 15000 });
  await pg.waitForTimeout(500);
  await pg.screenshot({ path: OUT + '/wp-f28-mobile-detail.png', fullPage: true });
  console.log('detail', JSON.stringify(await pg.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: innerWidth, h2: (document.querySelector('#detail-body h2') || {}).textContent, pre: document.querySelectorAll('#detail-body pre').length, text: document.getElementById('detail-body').innerText.slice(0, 500) }))));
  console.log('post_from_page', await pg.evaluate(() => fetch(location.pathname.replace('/v0.1/dashboard', '/v0.1/scan'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"urls":[]}' }).then(r => r.status)));
  await b.close();
})().catch(e => { console.log('FAILED', e.message); process.exit(1); });
