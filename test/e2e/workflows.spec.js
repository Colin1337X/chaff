import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { connect, createServer as tcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { build } from 'esbuild';
import { closeDb } from '../../src/server/db.js';
import { createServer } from '../../src/server/http.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { testOperator } from '../helpers/operator.js';

const password = 'synthetic-browser-test-only';
let proxy;
let service;
let directory;
let origin;
let swift;
let swiftProxy;
let swiftService;
let swiftAuthority;
let swiftOrigin;
let swiftHtml;
let swiftMain;
let swiftBoundaryPath;
const swiftRoot = process.env.CHAFF_TEST_SWIFT_ROOT;
const swiftRollover = process.env.CHAFF_TEST_SWIFT_ROLLOVER === '1';

async function freePort() {
  const reserve = tcpServer().listen(0, '127.0.0.1');
  await once(reserve, 'listening');
  const { port } = reserve.address();
  const released = once(reserve, 'close');
  reserve.close();
  await released;
  return port;
}

async function waitForNativeService(child, banner) {
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const started = await Promise.race([
    once(child.stdout, 'data').then(([data]) => String(data)),
    once(child, 'exit').then(([code]) => `Exit ${code}\n${stderr}`),
  ]);
  expect(started).toContain(banner);
}

test.beforeAll(async () => {
  if (swiftRollover && !swiftRoot) throw new Error('Set CHAFF_TEST_SWIFT_ROOT for the depth-20 rollover fixture.');
  directory = await mkdtemp(join(process.env.CHAFF_TEST_DB_ROOT ?? tmpdir(), 'chaff-ui-test-'));
  const key = join(directory, 'key.pem');
  const cert = join(directory, 'certificate.pem');
  const config = join(directory, 'openssl.cnf');
  await writeFile(config, '[req]\ndistinguished_name=dn\n[dn]\nCN=localhost\n');
  const certificate = spawnSync(process.env.CHAFF_TEST_OPENSSL ?? 'openssl', [
    'req', '-config', config, '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
  ], { encoding: 'utf8' });
  expect(certificate.status, certificate.stderr).toBe(0);
  const dbPath = join(directory, 'app.db');
  process.env.CHAFF_GUARD_PATH = join(directory, 'guard.db');
  process.env.CHAFF_CSRF_KEY = randomBytes(32).toString('base64url');
  const migrate = fileURLToPath(new URL('../../scripts/migrate.mjs', import.meta.url));
  const initialized = spawnSync(process.execPath, [migrate, '--init', dbPath], { encoding: 'utf8' });
  expect(initialized.status, initialized.stderr).toBe(0);
  const { pin } = await testOperator(directory, process.env.CHAFF_GUARD_PATH);
  const clientRoot = new URL('../../dist/client/', import.meta.url);
  const { cryptoWorker, main } = JSON.parse(await readFile(new URL('asset-manifest.json', clientRoot), 'utf8'));
  const bundle = await build({ entryPoints: [fileURLToPath(new URL('../../src/client/crypto-worker.js', import.meta.url))],
    bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022',
    define: { __CHAFF_ADMISSION_PIN__: JSON.stringify(Buffer.from(encode('OperatorPin', pin)).toString('base64url')) } });
  const tls = { key: await readFile(key), cert: await readFile(cert) };
  if (swiftRoot) {
    const windows = process.platform === 'win32';
    const executable = process.env.CHAFF_TEST_SWIFT_SERVER ||
      join(swiftRoot, 'pq-server', 'build', 'hardened', 'swift-pq-server' + (windows ? '.exe' : ''));
    const tool = process.env.CHAFF_TEST_SWIFT_TOOL ||
      join(swiftRoot, 'pq-server', 'build', 'hardened', 'rust', 'release', 'swift-pq-tool' + (windows ? '.exe' : ''));
    const secret = join(directory, 'treasury.seed');
    const publicKey = join(directory, 'treasury.pub');
    const authoritySeed = join(directory, 'authority.seed');
    const authorityKey = join(directory, 'authority.pub');
    const authorityWriter = join(directory, 'authority.token');
    const authorityDatabase = join(directory, 'authority.db');
    const nativeOptions = { encoding: 'utf8', windowsHide: true };
    for (const [seed, key] of [[secret, publicKey], [authoritySeed, authorityKey]]) {
      const keys = spawnSync(tool, ['treasury', seed, key], nativeOptions);
      expect(keys.status, keys.stderr || keys.error?.message).toBe(0);
    }
    await writeFile(authorityWriter, randomBytes(32), { mode: 0o600 });
    const network = randomBytes(32).toString('hex');
    const boundaryServer = swiftRollover && (process.env.CHAFF_TEST_SWIFT_BOUNDARY_SERVER ||
      join(swiftRoot, 'pq-server', 'build', 'hardened', 'swift-pq-boundary-fixture' + (windows ? '.exe' : '')));
    const frontier = join(directory, 'frontier.bin');
    let boundary;
    if (boundaryServer) {
      const description = spawnSync(boundaryServer, ['describe', network, frontier], nativeOptions);
      expect(description.status, description.stderr || description.error?.message).toBe(0);
      boundary = JSON.parse(description.stdout);
      expect(boundary.network).toBe(network);
      expect(boundary.leaves).toBe((1 << 20) - 1);
      swiftBoundaryPath = join(directory, 'boundary.json');
      await writeFile(swiftBoundaryPath, JSON.stringify(boundary));
    }
    const initializedAuthority = spawnSync(executable, ['witness-init', authorityDatabase, network,
      ...(boundary ? [String(boundary.seq), String(boundary.leaves), boundary.root, boundary.history] : [])], nativeOptions);
    expect(initializedAuthority.status, initializedAuthority.stderr || initializedAuthority.error?.message).toBe(0);
    const authorityPort = await freePort();
    swiftAuthority = spawn(executable, ['witness-serve', authorityDatabase, authoritySeed, authorityWriter, String(authorityPort)], {
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
    await waitForNativeService(swiftAuthority, 'SWIFT-PQ witness listening');
    const swiftPort = await freePort();
    const env = { ...process.env, SWIFT_WITNESS_HOST: '127.0.0.1', SWIFT_WITNESS_PORT: String(authorityPort),
      SWIFT_WITNESS_PUBLIC_KEY: authorityKey, SWIFT_WITNESS_WRITER_TOKEN: authorityWriter };
    const database = join(directory, 'swift-pq.db');
    const witness = join(directory, 'swift-pq-witness.db');
    const ledgerExecutable = boundaryServer || executable;
    const initializedSwift = spawnSync(ledgerExecutable, ['init', database, witness, publicKey,
      ...(boundary ? [network, boundary.root, boundary.history, frontier] : [])],
      { ...nativeOptions, env });
    expect(initializedSwift.status, initializedSwift.stderr || initializedSwift.error?.message).toBe(0);
    swiftService = spawn(ledgerExecutable, ['serve', database, witness, publicKey, String(swiftPort)], {
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, env,
    });
    await waitForNativeService(swiftService, 'SWIFT-PQ API listening');
    const metadata = await (await fetch('http://127.0.0.1:' + swiftPort + '/v2/network')).json();
    expect(metadata.network).toBe(network);
    const treasuryHash = createHash('sha256').update(await readFile(publicKey)).digest('hex');
    swift = {
      pin: 'sw2pin:' + metadata.network + ':' + treasuryHash,
      rollover: Boolean(boundary),
      async checkpoint() {
        const response = await fetch('http://127.0.0.1:' + swiftPort + '/v2/checkpoint');
        expect(response.status).toBe(200);
        return response.json();
      },
      async packetKind(seq) {
        const response = await fetch('http://127.0.0.1:' + swiftPort + '/v2/ledger?after=' + (seq - 1));
        expect(response.status).toBe(200);
        const page = Buffer.from(await response.arrayBuffer());
        expect(page.readUInt32LE(4)).toBeGreaterThan(0);
        const firstLength = page.readUInt32LE(88);
        expect(firstLength).toBeGreaterThan(0);
        expect(page.length).toBeGreaterThanOrEqual(92 + firstLength);
        return page[92];
      },
      async issue(address, amount) {
        const packet = join(directory, 'mint-' + randomBytes(8).toString('hex'));
        const generated = spawnSync(tool, ['mint', secret, address, String(amount), packet], { encoding: 'utf8', windowsHide: true });
        expect(generated.status, generated.stderr).toBe(0);
        const response = await fetch('http://127.0.0.1:' + swiftPort + '/v2/transactions', {
          method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: await readFile(packet),
        });
        expect(response.status, await response.text()).toBe(201);
      },
    };
    const storageModule = await readFile(join(swiftRoot, 'client', 'pq', 'state.js'));
    swiftProxy = createHttps(tls, (req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' }).end(swiftHtml);
        return;
      }
      if (req.url === '/storage-fixture') {
        res.writeHead(200, { 'Content-Type': 'text/html' }).end('<!doctype html><title>SHKL storage fixture</title>');
        return;
      }
      if (req.url === '/storage-fixture.mjs') {
        res.writeHead(200, { 'Content-Type': 'text/javascript' }).end(storageModule);
        return;
      }
      const upstream = request({ hostname: '127.0.0.1', port: swiftPort,
        path: req.url, method: req.method, headers: req.headers }, (reply) => {
        res.writeHead(reply.statusCode, reply.headers);
        reply.pipe(res);
      });
      upstream.on('error', () => res.destroy());
      req.pipe(upstream);
    });
    swiftProxy.listen(0, '127.0.0.1');
    await once(swiftProxy, 'listening');
    swiftOrigin = 'https://localhost:' + swiftProxy.address().port;
    swiftMain = (await build({ entryPoints: [fileURLToPath(new URL('../../src/client/main.js', import.meta.url))],
      bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022',
      define: { __CRYPTO_WORKER_URL__: JSON.stringify('./' + cryptoWorker.split('/').at(-1)),
        __CHAFF_SWIFT_WALLET_URL__: JSON.stringify(swiftOrigin), __CHAFF_SWIFT_V1_WALLET_URL__: '""' } })).outputFiles[0].contents;
  }
  proxy = createHttps(tls, (req, res) => {
    if (swiftMain && req.url === '/' + main && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/javascript', 'Cache-Control': 'no-store' }).end(swiftMain);
      return;
    }
    if (req.url === '/' + cryptoWorker && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/javascript', 'Cache-Control': 'no-store' }).end(bundle.outputFiles[0].contents);
      return;
    }
    const upstream = request({ hostname: '127.0.0.1', port: service.address().port,
      path: req.url, method: req.method, headers: req.headers }, (reply) => {
      res.writeHead(reply.statusCode, reply.headers);
      reply.pipe(res);
    });
    upstream.on('error', () => res.destroy());
    res.once('close', () => upstream.destroy());
    req.pipe(upstream);
  });
  proxy.on('upgrade', (req, socket, head) => {
    const upstream = connect(service.address().port, '127.0.0.1', () => {
      const headers = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) headers.push(req.rawHeaders[i] + ': ' + req.rawHeaders[i + 1]);
      upstream.write(req.method + ' ' + req.url + ' HTTP/1.1\r\n' + headers.join('\r\n') + '\r\n\r\n');
      if (head.length) upstream.write(head);
      upstream.pipe(socket).pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
    socket.once('close', () => upstream.destroy());
    upstream.once('close', () => socket.destroy());
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  origin = 'https://localhost:' + proxy.address().port;
  if (swiftRoot) {
    const output = join(directory, 'swift-wallet');
    const built = spawnSync(process.execPath, [join(swiftRoot, 'scripts', 'build.mjs'), output,
      ...(swiftBoundaryPath ? ['--test-boundary', swiftBoundaryPath] : [])], {
      cwd: swiftRoot, env: { ...process.env, SWIFT_CHAFF_ORIGIN: origin }, encoding: 'utf8',
    });
    expect(built.status, built.stderr).toBe(0);
    swiftHtml = await readFile(join(output, 'swift-wallet.html'));
  }
  service = await createServer({ origin, rpId: 'localhost', dbPath, port: 8787 });
  service.listen(0, '127.0.0.1');
  await once(service, 'listening');
});

test.afterAll(async () => {
  for (const server of [proxy, service, swiftProxy]) if (server?.listening) {
    const stopped = once(server, 'close');
    server.close();
    await stopped;
  }
  for (const child of [swiftService, swiftAuthority]) if (child?.exitCode === null && child.signalCode === null) {
    const exited = once(child, 'exit');
    child.kill();
    await exited;
  }
  await closeDb();
  if (directory) await rm(directory, { recursive: true, force: true });
});

async function browserDevice(browser, viewport) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport });
  const page = await context.newPage();
  const devtools = await context.newCDPSession(page);
  await devtools.send('WebAuthn.enable');
  const { authenticatorId } = await devtools.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { page, context, devtools, authenticatorId };
}

async function register(page, handle) {
  await page.goto(origin + '/#account');
  await page.getByLabel('Account handle').fill(handle);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible();
  const secret = await page.locator('main code').textContent();
  expect(secret).toMatch(/^[a-f0-9]{64}$/);
  await page.getByRole('button', { name: 'I saved the vault key' }).click();
  await page.getByRole('link', { name: 'Devices' }).click();
  await page.getByRole('button', { name: 'Refresh devices' }).click();
  await expect(page.getByText('Account fingerprint', { exact: true })).toBeVisible();
  return { secret, digest: await page.locator('main code').textContent() };
}

async function pin(page, handle, digest) {
  await page.getByLabel('Contact handle').fill(handle);
  await page.getByRole('button', { name: 'Look up contact' }).click();
  await expect(page.getByText(digest, { exact: true })).toBeVisible();
  await page.getByLabel('Full fingerprint received directly from this contact').fill(digest);
  await page.getByRole('button', { name: 'Verify contact fingerprint' }).click();
  await expect(page.getByText(handle + ' · fingerprint verified')).toBeVisible();
}

async function openVerifiedConversation(alice, bob, aliceHandle, bobHandle) {
  const one = await register(alice, aliceHandle);
  const two = await register(bob, bobHandle);
  await alice.getByRole('link', { name: 'Inbox', exact: true }).click();
  await bob.getByRole('link', { name: 'Inbox', exact: true }).click();
  await pin(alice, bobHandle, two.digest);
  await alice.getByRole('button', { name: 'Send invitation' }).click();
  await expect(alice.getByRole('button', { name: /Pending invitation/ })).toBeVisible();
  await bob.getByRole('button', { name: 'Refresh conversations' }).click();
  await bob.getByRole('button', { name: /Pending invitation/ }).click();
  await pin(bob, aliceHandle, one.digest);
  await bob.getByRole('button', { name: 'Accept verified invitation' }).click();
  await expect(bob.getByRole('button', { name: /Accepted invitation/ })).toBeVisible();
  await alice.getByRole('button', { name: 'Refresh conversations' }).click();
  await alice.getByRole('button', { name: /Accepted invitation/ }).click();
  await alice.getByRole('button', { name: 'Open accepted conversation' }).click();
  await alice.getByRole('button', { name: 'Verify and open archive' }).click();
  return [one, two];
}

async function logIn(page, handle) {
  await page.goto(origin + '/#account');
  await page.getByLabel('Account handle').fill(handle);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByText('Signed in as ' + handle)).toBeVisible();
}

async function checkSwift(alice, bob) {
  const openPopup = async (page, button, scope = page) => {
    const opened = page.waitForEvent('popup');
    await scope.getByRole('button', { name: button, exact: true }).click();
    const popup = await opened;
    await expect(popup.locator('#bridge')).toHaveText(/^Chaff /);
    return popup;
  };
  const createWallet = async (wallet, checkPin = false) => {
    await wallet.getByRole('button', { name: 'Create wallet', exact: true }).click();
    await wallet.getByLabel('Transfer server origin').fill(swiftOrigin);
    const pin = wallet.getByLabel('Network trust pin');
    if (checkPin) {
      await pin.fill(swift.pin.slice(0, -64) + '0'.repeat(64));
      await wallet.getByLabel('New password', { exact: true }).fill(password);
      await wallet.getByLabel('Confirm password', { exact: true }).fill(password);
      await wallet.getByRole('button', { name: 'Create wallet', exact: true }).click();
      await expect(wallet.getByRole('status')).toHaveText(/pin|treasury/i);
      await expect(wallet.getByLabel('Wallet address')).toBeHidden();
    }
    await pin.fill(swift.pin);
    await wallet.getByLabel('New password', { exact: true }).fill(password);
    await wallet.getByLabel('Confirm password', { exact: true }).fill(password);
    await wallet.getByRole('button', { name: 'Create wallet', exact: true }).click();
    await expect(wallet.getByRole('status')).toHaveText(/Wallet created/);
    return wallet.getByLabel('Wallet address').inputValue();
  };
  const sendChat = async (page, type) => {
    await expect(page.getByRole('textbox', { name: 'Message' })).toHaveValue(new RegExp('^swift-shkl:2:' + type + ':'));
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(page.locator('.footer-status')).toHaveText('Message persisted');
  };
  const unlock = async (wallet) => {
    await wallet.getByLabel('Password', { exact: true }).fill(password);
    await wallet.getByRole('button', { name: 'Unlock wallet' }).click();
  };

  async function transfer(pay, recipient, amount, balance, kind) {
    const before = await swift.checkpoint();
    await expect(pay.getByLabel('Recipient address')).toHaveValue(recipient);
    await pay.getByLabel('Amount in whole SHKL').fill(String(amount));
    await pay.getByRole('button', { name: 'Review transfer' }).click();
    await expect(pay.getByText(new RegExp(`^Send ${amount} SHKL to `))).toBeVisible();
    await pay.getByRole('button', { name: 'Confirm transfer' }).click();
    await expect(pay.locator('#balance')).toHaveText(String(balance), { timeout: 20000 });
    const after = await swift.checkpoint();
    expect(after.seq).toBe(before.seq + 1);
    expect(await swift.packetKind(after.seq)).toBe(kind);

    const returned = pay.waitForEvent('close');
    await pay.getByRole('button', { name: 'Return receipt to Chaff' }).click();
    await returned;
    await sendChat(alice, 'receipt');

    await bob.getByRole('button', { name: 'Check for messages' }).click();
    const receipt = bob.locator('main article').filter({ hasText: `Shared SWIFT receipt · ${amount} SHKL` });
    await expect(receipt).toBeVisible();
    const verifying = await openPopup(bob, 'Verify in SWIFT', receipt);
    await unlock(verifying);
    await expect(verifying.locator('#receipt-check')).toHaveText(new RegExp(`Received ${amount} SHKL · Shielded receipt verified`));
    await verifying.close();
    return after.seq;
  }

  const receive = await openPopup(bob, 'Share SWIFT wallet address');
  const recipient = await createWallet(receive, true);
  await receive.getByRole('button', { name: 'Return address to Chaff' }).click();
  await sendChat(bob, 'address');
  await alice.getByRole('button', { name: 'Check for messages' }).click();
  const pay = await openPopup(alice, 'Send SHKL in SWIFT');
  const payer = await createWallet(pay);
  await swift.issue(payer, 50);
  await pay.getByRole('button', { name: 'Sync ledger' }).click();
  const firstKind = swift.rollover ? 3 : 2;
  const priorSeq = await transfer(pay, recipient, 13, 37, firstKind);

  const reopened = await openPopup(alice, 'Send SHKL in SWIFT');
  const cursors = [];
  reopened.on('request', (request) => {
    const url = new URL(request.url());
    if (url.pathname === '/v2/ledger') cursors.push(Number(url.searchParams.get('after')));
  });
  await unlock(reopened);
  await expect(reopened.getByRole('status')).toHaveText('Wallet unlocked.');
  await expect(reopened.locator('#balance')).toHaveText('37');
  expect(cursors[0]).toBe(priorSeq);
  expect(cursors.every((cursor) => cursor >= priorSeq)).toBe(true);
  await transfer(reopened, recipient, 7, 30, swift.rollover ? 4 : 2);
}

test('SHKL wallet storage protects pending transfers and checkpoints across tabs', async ({ browser }) => {
  test.skip(!swiftRoot, 'Set CHAFF_TEST_SWIFT_ROOT to enable the SHKL fixture');
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const [left, right] = await Promise.all([context.newPage(), context.newPage()]);
    await Promise.all([left, right].map((page) => page.goto(swiftOrigin + '/storage-fixture')));
    const wallet = 'synthetic wallet storage';
    const pending = (tx) => ({ wallet, tx, sealed: 'synthetic record ' + tx });
    const reserve = (page, record) => page.evaluate(async (value) => {
      const { reserveOutbox } = await import('/storage-fixture.mjs');
      return reserveOutbox(value);
    }, record);
    const competing = await Promise.all([reserve(left, pending('a')), reserve(right, pending('b'))]);
    expect(competing.filter(Boolean)).toHaveLength(1);
    const first = competing[0] ? 'a' : 'b';
    const remove = (page, tx) => page.evaluate(async ({ wallet, tx }) => {
      const { removeOutbox } = await import('/storage-fixture.mjs');
      await removeOutbox(wallet, tx);
    }, { wallet, tx });
    await remove(left, first);
    expect(await reserve(left, pending('later'))).toBe(true);
    await remove(right, first);
    const remaining = await left.evaluate(async (wallet) => {
      const { readOutbox } = await import('/storage-fixture.mjs');
      return readOutbox(wallet);
    }, wallet);
    expect(remaining).toEqual([pending('later')]);

    const advance = (page, expected, candidate) => page.evaluate(async ({ wallet, expected, candidate }) => {
      const { advanceCheckpoint } = await import('/storage-fixture.mjs');
      return advanceCheckpoint(wallet, expected, candidate);
    }, { wallet, expected, candidate });
    const base = { seq: 1, root: '1'.repeat(96), history: '1'.repeat(64) };
    const next = { seq: 2, root: '2'.repeat(96), history: '2'.repeat(64) };
    expect(await advance(left, undefined, base)).toBe(true);
    expect(await advance(right, base, next)).toBe(true);
    expect(await advance(left, base, { ...base, history: '3'.repeat(64) })).toBe(false);
  } finally { await context.close(); }
});

test('SHKL payments and receipts survive a wallet reopen in Chaff', async ({ browser }) => {
  test.skip(!swiftRoot, 'Set CHAFF_TEST_SWIFT_ROOT to enable the SHKL fixture');
  const devices = [];
  try {
    for (const viewport of [{ width: 1280, height: 900 }, { width: 420, height: 720 }]) {
      devices.push(await browserDevice(browser, viewport));
    }
    const [{ page: alice }, { page: bob }] = devices;
    await openVerifiedConversation(alice, bob, 'shkl_alice', 'shkl_bob');
    await alice.getByRole('textbox', { name: 'Message' }).fill('Ready for SHKL');
    await alice.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(alice.locator('.footer-status')).toHaveText('Message persisted', { timeout: 15000 });
    await bob.getByRole('button', { name: 'Refresh conversations' }).click();
    await bob.getByRole('button', { name: 'Verify and open archive' }).click();
    await expect(bob.getByText('Ready for SHKL', { exact: true })).toBeVisible();
    const name = swift.rollover ? 'Send V3 across depth 20, reopen, and send V4' : 'Verify two sealed SHKL payments';
    await test.step(name, () => checkSwift(alice, bob));
  } finally {
    await Promise.all(devices.map(({ context }) => context.close()));
  }
});

test('T16 browser welcome, cooperative rotation and offline emergency adoption', async ({ browser }) => {
  const devices = [];
  try {
    for (const viewport of [{ width: 1280, height: 900 }, { width: 320, height: 720 }, { width: 900, height: 720 }]) {
      devices.push(await browserDevice(browser, viewport));
    }
    const [alice, bob, third] = devices;
    const a = alice.page;
    const b = bob.page;
    const c = third.page;
    await a.addInitScript(() => {
      const real = window.setTimeout.bind(window);
      window.setTimeout = (callback, delay, ...args) =>
        real(callback, delay >= 45_000 && delay <= 105_000 && delay % 1000 === 0 ? 350 : delay, ...args);
    });
    const [one, two] = await openVerifiedConversation(a, b, 'ui_alice', 'ui_bob');
    await a.getByRole('textbox', { name: 'Message' }).fill('<img> verified literal');
    const payload = Buffer.from('synthetic attachment\x00\xff', 'latin1');
    await a.getByLabel('Attachment').setInputFiles({ name: 'example.bin', mimeType: 'application/octet-stream', buffer: payload });
    await a.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(a.locator('.footer-status')).toHaveText('Message persisted');
    await b.getByRole('button', { name: 'Refresh conversations' }).click();
    await b.getByRole('button', { name: 'Verify and open archive' }).click();
    await expect(b.getByText('<img> verified literal', { exact: true })).toBeVisible();
    await expect(b.locator('main img')).toHaveCount(0);
    const saved = b.waitForEvent('download');
    await b.getByRole('button', { name: 'Save verified attachment' }).click();
    expect(await readFile(await (await saved).path())).toEqual(payload);
    await b.keyboard.press('Tab');
    await expect(b.locator(':focus')).toHaveCount(1);

    await a.bringToFront();
    const routes = [];
    const track = (req) => {
      const route = new URL(req.url()).pathname;
      if (route === '/v1/put' || route === '/v1/append') routes.push([route, req.postDataBuffer().length]);
    };
    a.on('request', track);
    await a.getByRole('textbox', { name: 'Message' }).fill('Visible cover comparison');
    await a.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(a.locator('.footer-status')).toHaveText('Message persisted');
    expect(routes).toHaveLength(2);
    const ordinary = routes.splice(0);
    await a.getByRole('link', { name: 'Cover traffic' }).click();
    const cover = a.getByRole('checkbox', { name: 'Enable cover traffic for this conversation' });
    const dummy = a.waitForResponse((response) => new URL(response.url()).pathname === '/v1/append' && response.ok());
    await cover.check();
    await dummy;
    await cover.uncheck();
    expect(routes.slice(0, 2)).toEqual(ordinary);
    a.off('request', track);
    await b.getByRole('button', { name: 'Check for messages' }).click();
    await expect(b.getByText('Visible cover comparison', { exact: true })).toBeVisible();
    await expect(b.locator('main article')).toHaveCount(2);
    const credentials = await bob.devtools.send('WebAuthn.getCredentials', { authenticatorId: bob.authenticatorId });
    for (const credential of credentials.credentials) {
      await third.devtools.send('WebAuthn.addCredential', { authenticatorId: third.authenticatorId, credential });
    }
    await logIn(c, 'ui_bob');
    const synchronized = await third.devtools.send('WebAuthn.getCredentials', { authenticatorId: third.authenticatorId });
    for (const credential of synchronized.credentials) {
      await bob.devtools.send('WebAuthn.removeCredential', { authenticatorId: bob.authenticatorId,
        credentialId: credential.credentialId });
      await bob.devtools.send('WebAuthn.addCredential', { authenticatorId: bob.authenticatorId, credential });
    }
    await c.getByRole('link', { name: 'Devices' }).click();
    await c.getByLabel('Full account fingerprint from a trusted device').fill(two.digest);
    await c.getByRole('button', { name: 'Request device approval' }).click();
    await expect(c.getByRole('button', { name: 'Bind approved device' })).toBeVisible();
    const fingerprint = await c.locator('main code').first().textContent();
    const deviceSecret = await c.locator('main code').last().textContent();
    await b.getByRole('link', { name: 'Devices' }).click();
    await b.getByRole('button', { name: 'Refresh devices' }).click();
    await b.getByLabel('Full fingerprint from the requesting device').fill(fingerprint);
    await b.getByRole('button', { name: 'Approve compared device' }).click();
    await expect(b.locator('.footer-status')).toHaveText('Device approved');
    await b.getByRole('button', { name: 'Deliver selected conversation key' }).click();
    await expect(b.locator('.footer-status')).toHaveText('Current archive key delivered');
    await c.getByRole('button', { name: 'Bind approved device' }).click();
    await expect(c.locator('.footer-status')).toHaveText('Vault unlocked · device authorized');
    await c.getByRole('link', { name: 'Inbox', exact: true }).click();
    await pin(c, 'ui_alice', one.digest);
    await c.getByRole('button', { name: 'Refresh conversations' }).click();
    await c.getByRole('button', { name: / · Open$/ }).click();
    await c.getByRole('button', { name: 'Verify and open archive' }).click();
    await expect(c.getByText('<img> verified literal', { exact: true })).toBeVisible();
    await c.getByRole('link', { name: 'Account', exact: true }).click();
    await c.getByRole('button', { name: 'Lock vault' }).click();
    await expect(c.getByRole('button', { name: 'Unlock vault' })).toBeVisible();
    await expect(c.getByText('<img> verified literal', { exact: true })).toHaveCount(0);
    await c.getByLabel('Vault key').fill(deviceSecret);
    await c.getByRole('button', { name: 'Unlock vault' }).click();
    await expect(c.locator('.footer-status')).toHaveText('Vault unlocked · device authorized');

    const protection = (page) => page.getByRole('link', { name: 'Protection', exact: true }).click();
    const refresh = (page) => page.getByRole('button', { name: 'Refresh protection state' }).click();
    const reopen = async (page) => {
      await page.getByRole('link', { name: 'Inbox', exact: true }).click();
      await page.getByRole('button', { name: 'Refresh conversations' }).click();
      await page.getByRole('button', { name: / · Open$/ }).click();
      await page.getByRole('button', { name: 'Verify and open archive' }).click();
    };
    const migrate = async (page, epoch) => {
      await page.getByRole('button', { name: 'Migrate frozen archive' }).click();
      await expect(page.locator('.footer-status')).toHaveText('Candidate ready for publication');
      await expect.poll(async () => {
        await refresh(page);
        return page.getByText('Archive epoch ' + epoch, { exact: true }).count();
      }).toBe(1);
    };
    await protection(a);
    await a.getByRole('button', { name: 'Offer cooperative rotation' }).click();
    await expect(a.getByText('Your cooperative rotation awaits peer acceptance.')).toBeVisible();
    await protection(b);
    await refresh(b);
    await b.getByRole('button', { name: 'Accept rotation', exact: true }).click();
    await expect(b.getByText('Conversation frozen', { exact: true }).last()).toBeVisible();
    await bob.context.setOffline(true);
    await refresh(a);
    await migrate(a, 2);
    await reopen(c);
    await expect(c.getByText('<img> verified literal', { exact: true })).toBeVisible();
    a.once('dialog', (dialog) => dialog.accept());
    await a.getByRole('button', { name: 'Start emergency protection' }).click();
    await expect(a.getByText('Emergency freeze', { exact: true }).last()).toBeVisible();
    await migrate(a, 3);
    await bob.context.setOffline(false);
    const adoptionCount = () => {
      const db = new DatabaseSync(join(directory, 'app.db'), { readOnly: true });
      try {
        return db.prepare('SELECT count(*) AS n FROM adoptions WHERE epoch=3').get().n;
      } finally {
        db.close();
      }
    };
    const adoptedBefore = adoptionCount();
    let changed = false;
    const tamper = async (route) => {
      const upstream = await route.fetch();
      if (!upstream.ok()) return route.fulfill({ response: upstream });
      const page = decode('P-reset-lineage', Uint8Array.from(await upstream.body()));
      const proofs = page.proofs.map((raw, index) => {
        if (changed || index !== 1) return raw;
        const proof = decode('Proof', raw);
        const receipt = decode('ReceiptV2', proof.receipt);
        receipt.admission.sig[0] ^= 1;
        changed = true;
        return encode('Proof', { ...proof, receipt: encode('ReceiptV2', receipt) });
      });
      return route.fulfill({ response: upstream, body: Buffer.from(encode('P-reset-lineage', { ...page, proofs })) });
    };
    await bob.context.route('**/v1/reset/lineage', tamper);
    await reopen(b);
    await expect(b.getByRole('alert')).toHaveText(/Verification failed/);
    expect(changed).toBe(true);
    await expect(b.locator('main article')).toHaveCount(0);
    expect(adoptionCount()).toBe(adoptedBefore);
    await bob.context.unroute('**/v1/reset/lineage', tamper);
    await b.getByRole('button', { name: 'Verify and open archive' }).click();
    await expect(b.getByText('<img> verified literal', { exact: true })).toBeVisible();
    expect(adoptionCount()).toBe(adoptedBefore + 1);
    const rotatedDownload = b.waitForEvent('download');
    await b.getByRole('button', { name: 'Save verified attachment' }).click();
    expect(await readFile(await (await rotatedDownload).path())).toEqual(payload);
  } finally {
    for (const { context } of devices) await context.close();
  }
});

test('T13 cover rotates eligible conversations and shares its rolling budget across real tabs', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const module = await readFile(new URL('../../src/client/cover.js', import.meta.url));
    await context.route('**/cover-fixture.js', (route) => route.fulfill({
      body: module, contentType: 'text/javascript',
    }));
    async function harness() {
      const page = await context.newPage();
      await page.goto(origin + '/#cover');
      await page.evaluate(async () => {
        const { startCover } = await import('/cover-fixture.js');
        const schedule = new Map();
        const realTimeout = window.setTimeout.bind(window);
        const clearReal = window.clearTimeout.bind(window);
        const random = crypto.getRandomValues.bind(crypto);
        let clock = 0;
        let visible = true;
        let pause = '';
        let stop;
        const state = {};
        const sent = [];
        const events = new EventTarget();
        // Drive only cover's 45–105 second timer. IndexedDB and Web Locks remain native.
        window.setTimeout = (callback, delay, ...args) => {
          if (delay < 45_000 || delay > 105_000) return realTimeout(callback, delay, ...args);
          schedule.set(--clock, callback);
          return clock;
        };
        window.clearTimeout = (id) => id < 0 ? schedule.delete(id) : clearReal(id);
        crypto.getRandomValues = (value) => value instanceof Uint32Array && value.length === 1 ? value.fill(0) : random(value);
        Object.defineProperty(document, 'visibilityState', { get: () => visible ? 'visible' : 'hidden' });
        window.fixture = {
          start: () => {
            stop = startCover([3, 1, 2].map((id) => new Uint8Array(32).fill(id)), async (id, pair, _signal, count) => {
              sent.push(id[0]);
              await count(pair.put.byteLength);
              await count(pair.append.byteLength);
            }, {
              deviceId: new Uint8Array(32).fill(8), events, ready: () => true, pauseReason: () => pause,
              prepare: () => ({ put: new Uint8Array(50), append: new Uint8Array(60) }),
              status: (sample) => Object.assign(state, sample),
            });
          },
          stop: () => stop?.(),
          status: () => ({ ...state, timers: schedule.size, sent: sent.slice() }),
          hidden: (value) => { visible = !value; document.dispatchEvent(new Event('visibilitychange')); },
          pause: (reason) => { pause = reason; events.dispatchEvent(new Event('change')); },
          tick: () => {
            const next = schedule.entries().next().value;
            if (!next) return false;
            schedule.delete(next[0]);
            next[1]();
            return true;
          },
        };
      });
      return page;
    }
    const first = await harness();
    const second = await harness();
    const snapshot = (page) => page.evaluate(() => window.fixture.status());
    const command = (page, name, value) => page.evaluate(([id, value]) => window.fixture[id](value), [name, value]);
    const fire = (page) => command(page, 'tick');
    await command(first, 'start');
    await expect.poll(async () => (await snapshot(first)).timers).toBe(1);
    await command(second, 'start');
    await expect.poll(async () => second.evaluate(async () => (await navigator.locks.query()).held.length)).toBe(1);
    await command(first, 'hidden', true);
    expect(await fire(first)).toBe(false);
    expect((await snapshot(first)).reason).toBe('Page hidden');
    await command(first, 'hidden', false);
    await command(first, 'pause', 'Backpressure');
    expect(await fire(first)).toBe(false);
    await command(first, 'pause', '');
    for (let count = 1; count <= 16; count++) {
      expect(await fire(first)).toBe(true);
      await expect.poll(async () => {
        const status = await snapshot(first);
        return [status.measuredBytes, status.timers];
      }).toEqual([count * 110, 1]);
    }
    const budget = await snapshot(first);
    expect(budget.sent).toEqual(Array.from({ length: 16 }, (_, index) => index % 3 + 1));
    expect(budget.reservedBytes).toBe(512 * 1024);
    expect((await snapshot(second)).sent).toEqual([]);
    expect(await fire(first)).toBe(true);
    await expect.poll(async () => (await snapshot(first)).timers).toBe(1);
    expect((await snapshot(first)).sent).toHaveLength(16);
    await first.close();
    await expect.poll(async () => second.evaluate(async () => (await navigator.locks.query()).held.length)).toBe(0);
    await command(second, 'start');
    await expect.poll(async () => (await snapshot(second)).reservedBytes).toBe(512 * 1024);
    expect(await fire(second)).toBe(true);
    await expect.poll(async () => (await snapshot(second)).timers).toBe(1);
    expect((await snapshot(second)).sent).toEqual([]);
    await command(second, 'stop');
    expect(await fire(second)).toBe(false);
  } finally {
    await context.close();
  }
});
