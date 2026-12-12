import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

const gateIds = [
  'T01', 'T02', 'T03', 'T04', 'T05', 'T06', 'T07', 'T08', 'T09', 'T10', 'T11', 'T12', 'T13', 'T14', 'T15',
  'T16', 'NTFS', 'EXT4', 'BROWSER_MATRIX', 'HARDWARE_PASSKEYS', 'CADDY_FREEZE', 'CONTROLLED_COPIES', 'SUPPLY_CHAIN',
  'A01', 'INDEPENDENT_REVIEW', 'PRIVACY_RETENTION', 'OPERATOR_ACCEPTANCE',
];
const fixtureArtifact = { path: 'report.txt', sha256: digest('reviewed evidence') };
const gate = {
  status: 'pass', exitCode: 0, omissions: [], platform: 'fixture', runtime: 'fixture',
  command: 'fixture', observed: 'fixture', owner: 'fixture', date: 'fixture', artifact: fixtureArtifact,
};

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'chaff-release-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  async function write(path, contents) {
    const file = join(directory, path);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, contents);
  }
  for (const dir of ['scripts', 'src', 'ops', 'migrations', 'test']) await mkdir(join(directory, dir));
  for (const file of ['.node-version', 'package.json', 'package-lock.json', 'playwright.config.js']) await write(file, '{}');
  await copyFile(new URL('../../scripts/release-check.mjs', import.meta.url), join(directory, 'scripts/release-check.mjs'));
  const run = (...args) => spawnSync(process.execPath, ['scripts/release-check.mjs', ...args], {
    cwd: directory, encoding: 'utf8', windowsHide: true,
  });
  const base = run('--revision');
  assert.equal(base.status, 0, base.stderr);
  await write('docs/report.txt', 'reviewed evidence');
  const ledger = {
    revision: base.stdout.trim(),
    results: Object.fromEntries(gateIds.map((id) => [id, structuredClone(gate)])),
  };
  async function save() {
    await write('docs/release-evidence.json', JSON.stringify(ledger));
  }
  async function build(swift) {
    const assets = { main: 'assets/main-AAAAAAAA.js', cryptoWorker: 'assets/crypto-worker-BBBBBBBB.js', swift };
    await write('dist/client/asset-manifest.json', JSON.stringify(assets));
    await write('dist/client/index.html', '<!doctype html><title>Fixture</title>');
    await write('dist/client/styles.css', 'body { margin: 0; }');
    await write('dist/client/' + assets.main, 'export const main = true;');
    await write('dist/client/' + assets.cryptoWorker, 'export const worker = true;');
    return assets;
  }
  await save();
  return { write, run, ledger, build, save };
}

test('release checker validates declared supporting evidence and the run manifest', async (t) => {
  const { run, write, ledger, save } = await fixture(t);
  const badArgs = run('unknown');
  assert.equal(badArgs.status, 2);
  assert.match(badArgs.stderr, /Usage:/);
  const missing = run('pilot', '--evidence', 'missing.json');
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /Evidence ledger is missing/);
  await write('outside.txt', 'reviewed evidence');
  ledger.results.T01.artifact = { ...fixtureArtifact, path: '../outside.txt' };
  await save();
  const outside = run('pilot');
  assert.equal(outside.status, 1);
  assert.match(outside.stderr, /Missing complete evidence for T01/);
  ledger.results.T01.artifact = fixtureArtifact;
  await save();
  let result = run('pilot');
  assert.equal(result.status, 0, result.stderr);
  await write('docs/support.txt', 'original supporting evidence');
  ledger.results.T01.supportingArtifacts = [{ path: 'support.txt', sha256: digest('original supporting evidence') }];
  ledger.runManifest = { path: 'runs.json', sha256: digest('original manifest') };
  await write('docs/runs.json', 'original manifest');
  await save();
  result = run('pilot');
  assert.equal(result.status, 0, result.stderr);
  await write('docs/support.txt', 'edited');
  await write('docs/runs.json', 'edited');
  result = run('pilot');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /EVIDENCE_MANIFEST, T01/);
});

test('stronger release checker requires a built operator pin and exact acceptance when transfers are disabled', async (t) => {
  const { run, build, write, ledger, save } = await fixture(t);
  let result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /DEPLOYMENT_ARTIFACTS/);
  await build({ walletUrl: '', legacyWalletUrl: '' });
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /OPERATOR_PIN/);
  assert.match(result.stderr, /OPERATOR_ACCEPTANCE/);
  assert.doesNotMatch(result.stderr, /SHKL_TRANSFERS/);
  async function acceptDeployment() {
    const deployment = run('--deployment');
    assert.equal(deployment.status, 0, deployment.stderr);
    ledger.results.OPERATOR_ACCEPTANCE.deploymentSha256 = JSON.parse(deployment.stdout).sha256;
    await save();
  }
  await acceptDeployment();
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Missing complete evidence for OPERATOR_PIN\./);
  await write('dist/client/operator-pin.bin', '');
  await acceptDeployment();
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Missing complete evidence for OPERATOR_PIN\./);
  await write('dist/client/operator-pin.bin', 'fixture operator pin');
  await acceptDeployment();
  result = run('stronger');
  assert.equal(result.status, 0, result.stderr);
  await write('dist/client/styles.css', '');
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /DEPLOYMENT_ARTIFACTS/);
  assert.doesNotMatch(result.stderr, /SHKL_TRANSFERS/);
});

test('enabled transfers require reviewed evidence for this build and every configured wallet', async (t) => {
  const { run, write, build, ledger, save } = await fixture(t);
  const url = 'https://wallet.example.test/shielded.html';
  const legacyUrl = 'https://legacy.example.test/wallet.html';
  await build({ walletUrl: url, legacyWalletUrl: legacyUrl });
  let result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /OPERATOR_PIN/);
  assert.match(result.stderr, /SHKL_TRANSFERS/);
  await write('dist/client/operator-pin.bin', 'fixture operator pin');
  result = run('--deployment');
  assert.equal(result.status, 0, result.stderr);
  const { sha256, swift } = JSON.parse(result.stdout);
  assert.deepEqual(swift, { walletUrl: url, legacyWalletUrl: legacyUrl });
  ledger.results.OPERATOR_ACCEPTANCE.deploymentSha256 = sha256;
  await save();
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /SHKL_TRANSFERS/);

  async function artifact(path, bytes) {
    await write('docs/' + path, bytes);
    return { path, sha256: digest(bytes) };
  }
  const wallet = { url, ...await artifact('wallet.html', 'shielded wallet') };
  const legacy = { url: legacyUrl, ...await artifact('legacy.html', 'legacy wallet') };
  const ledgerArtifact = await artifact('ledger.bin', 'ledger bytes');
  const checkpointAuthority = await artifact('authority.bin', 'authority bytes');
  ledger.results.SHKL_TRANSFERS = {
    ...gate, deploymentSha256: sha256,
    swiftArtifacts: { wallets: [wallet], ledger: ledgerArtifact, checkpointAuthority },
  };
  await save();
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /SHKL_TRANSFERS/);
  ledger.results.SHKL_TRANSFERS.swiftArtifacts.wallets.push(legacy);
  await save();
  result = run('stronger');
  assert.equal(result.status, 0, result.stderr);
  await write('dist/client/asset-manifest.json', JSON.stringify({
    main: 'assets/main-AAAAAAAA.js', cryptoWorker: 'assets/crypto-worker-BBBBBBBB.js',
    swift: { walletUrl: '', legacyWalletUrl: '' },
  }));
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /OPERATOR_ACCEPTANCE/);
  assert.doesNotMatch(result.stderr, /SHKL_TRANSFERS/);
  await build({ walletUrl: url, legacyWalletUrl: legacyUrl });
  await write('docs/authority.bin', 'different authority');
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /SHKL_TRANSFERS/);

  await write('docs/authority.bin', 'authority bytes');
  await write('dist/client/styles.css', 'body { margin: 1rem; }');
  result = run('stronger');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /SHKL_TRANSFERS/);
});
