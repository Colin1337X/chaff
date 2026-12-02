import assert from 'node:assert/strict';
import { access, readFile } from 'node:fs/promises';
import test from 'node:test';

const clientDir = new URL('../../dist/client/', import.meta.url);

test('built static UI references local main, CSS, and worker assets', async () => {
  const html = await readFile(new URL('index.html', clientDir), 'utf8');
  const manifest = JSON.parse(await readFile(new URL('asset-manifest.json', clientDir), 'utf8'));
  assert.match(html, /<script type="module" src="\.\/assets\/main-[^"/]+\.js"><\/script>/);
  assert.match(html, /<link rel="stylesheet" href="\.\/styles\.css">/);
  assert.match(html, /<meta name="crypto-worker" content="\.\/assets\/crypto-worker-[^"/]+\.js">/);
  await access(new URL(manifest.main, clientDir));
  await access(new URL(manifest.cryptoWorker, clientDir));
  await access(new URL('styles.css', clientDir));
  assert.ok(manifest.main.startsWith('assets/main-'));
  assert.ok(manifest.cryptoWorker.startsWith('assets/crypto-worker-'));
});

test('static entry markup has keyboard-readable status and no inline executable code', async () => {
  const sourceHtml = await readFile(new URL('../../src/client/index.html', import.meta.url), 'utf8');
  assert.match(sourceHtml, /<main\b/);
  const persistentMarkup = sourceHtml.replace(/<main\b[^>]*>[\s\S]*?<\/main>/, '');
  assert.match(persistentMarkup, /role="status" aria-live="polite"/);
  assert.match(sourceHtml, /synthetic data only/i);
  assert.doesNotMatch(sourceHtml, /<script(?! type="module" src=)[^>]*>/i);
  assert.doesNotMatch(sourceHtml, /\son[a-z]+\s*=/i);
});

test('static views contain truthful disabled controls and no seeded data', async () => {
  const views = await readFile(new URL('../../src/client/views.js', import.meta.url), 'utf8');
  for (const label of ['Continue', 'Compare device fingerprint', 'Approve device', 'Send', 'Start rotation', 'Start emergency protection']) {
    assert.ok(views.includes(label), `missing static label: ${label}`);
  }
  assert.match(views, /button\.disabled = true/);
  assert.match(views, /No conversations yet/);
  assert.match(views, /replaceChildren/);
});
