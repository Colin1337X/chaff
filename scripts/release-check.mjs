import { createHash } from 'node:crypto';
import { readdir, readFile, realpath, stat } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const hash = (data) => createHash('sha256').update(data).digest('hex');
const digestPattern = /^[a-f0-9]{64}$/;
const development = ['T01', 'T02', 'T03', 'T04', 'T05', 'T06', 'T07', 'T08', 'T09', 'T12', 'T13', 'T14', 'T16'];
const pilot = [...development, 'T10', 'T11', 'T15', 'NTFS', 'EXT4', 'BROWSER_MATRIX', 'HARDWARE_PASSKEYS',
  'CADDY_FREEZE', 'CONTROLLED_COPIES', 'SUPPLY_CHAIN', 'A01'];
const accepted = {
  development,
  pilot,
  stronger: [...pilot, 'INDEPENDENT_REVIEW', 'PRIVACY_RETENTION', 'OPERATOR_ACCEPTANCE'],
};

async function revision() {
  const files = ['.node-version', 'package.json', 'package-lock.json', 'playwright.config.js'];
  async function collect(directory) {
    for (const entry of await readdir(resolve(root, directory), { withFileTypes: true })) {
      const next = directory + '/' + entry.name;
      if (entry.isDirectory()) await collect(next);
      else if (entry.isFile()) files.push(next);
      else throw new Error('Revision contains a nonregular source path');
    }
  }
  for (const directory of ['src', 'scripts', 'test', 'migrations', 'ops']) await collect(directory);
  const manifest = [];
  for (const file of files.sort()) manifest.push([file, hash(await readFile(resolve(root, file)))]);
  return hash(JSON.stringify(manifest));
}

async function localFile(base, name) {
  if (typeof name !== 'string' || !name || isAbsolute(name)) throw new Error('Expected a relative file path');
  const path = await realpath(resolve(base, name));
  const subpath = relative(base, path);
  if (!subpath || subpath.startsWith('..') || isAbsolute(subpath) || !(await stat(path)).isFile()) {
    throw new Error('Expected a regular file within the artifact directory');
  }
  return readFile(path);
}

async function validArtifact(artifact, evidenceRoot) {
  if (typeof artifact?.sha256 !== 'string' || !digestPattern.test(artifact.sha256)) return false;
  try {
    return hash(await localFile(evidenceRoot, artifact.path)) === artifact.sha256;
  } catch {
    return false;
  }
}

async function validResult(item, evidenceRoot) {
  if (item?.status !== 'pass' || item.exitCode !== 0 || !Array.isArray(item.omissions) || item.omissions.length) return false;
  if (!['platform', 'runtime', 'command', 'observed', 'owner', 'date'].every((field) =>
    typeof item[field] === 'string' && item[field].trim())) return false;
  const supporting = Object.hasOwn(item, 'supportingArtifacts') ? item.supportingArtifacts : [];
  if (!Array.isArray(supporting)) return false;
  for (const artifact of [item.artifact, ...supporting]) {
    if (!await validArtifact(artifact, evidenceRoot)) return false;
  }
  return true;
}

function validWalletUrl(value) {
  if (value === '') return true;
  if (typeof value !== 'string') return false;
  const url = URL.parse(value);
  return Boolean(url && url.href === value && url.protocol === 'https:' &&
    !url.username && !url.password && !url.search && !url.hash);
}

async function deployment() {
  const directory = await realpath(resolve(root, 'dist/client'));
  const manifestBytes = await localFile(directory, 'asset-manifest.json');
  const { main, cryptoWorker, swift } = JSON.parse(manifestBytes);
  if (typeof main !== 'string' || typeof cryptoWorker !== 'string' ||
    !/^assets\/main-[A-Z\d]{8}\.js$/.test(main) || !/^assets\/crypto-worker-[A-Z\d]{8}\.js$/.test(cryptoWorker) ||
    !validWalletUrl(swift?.walletUrl) || !validWalletUrl(swift?.legacyWalletUrl)) {
    throw new Error('Invalid deployment asset manifest');
  }
  const assets = [{ path: 'asset-manifest.json', sha256: hash(manifestBytes) }];
  for (const path of ['index.html', 'styles.css', main, cryptoWorker]) {
    const bytes = await localFile(directory, path);
    if (bytes.length === 0 || bytes.length > 2 * 1024 * 1024) throw new Error('Invalid deployment asset size');
    assets.push({ path, sha256: hash(bytes) });
  }
  try {
    const path = 'operator-pin.bin';
    const bytes = await localFile(directory, path);
    assets.push({ path, sha256: hash(bytes) });
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return { sha256: hash(JSON.stringify(assets)), swift, assets };
}

async function validTransfers(item, build, walletUrls, evidenceRoot) {
  if (item?.deploymentSha256 !== build.sha256 || !await validResult(item, evidenceRoot)) return false;
  const { wallets, ledger, checkpointAuthority } = item.swiftArtifacts ?? {};
  if (!Array.isArray(wallets) || wallets.length !== walletUrls.size ||
    new Set(wallets.map((wallet) => wallet?.url)).size !== walletUrls.size ||
    wallets.some((wallet) => !walletUrls.has(wallet?.url))) return false;
  for (const artifact of [...wallets, ledger, checkpointAuthority]) {
    if (!await validArtifact(artifact, evidenceRoot)) return false;
  }
  return true;
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--revision') {
    console.log(await revision());
    return;
  }
  if (args.length === 1 && args[0] === '--deployment') {
    console.log(JSON.stringify(await deployment(), null, 2));
    return;
  }
  const gate = args[0] ?? 'pilot';
  if (!Object.hasOwn(accepted, gate) || (args.length !== 0 && args.length !== 1 && (args.length !== 3 || args[1] !== '--evidence'))) {
    console.error('Usage: node scripts/release-check.mjs [development|pilot|stronger] [--evidence FILE] or --revision or --deployment');
    process.exitCode = 2;
    return;
  }
  const current = await revision();
  const source = resolve(args[2] ?? resolve(root, 'docs', 'release-evidence.json'));
  let report;
  try {
    report = JSON.parse(await readFile(source, 'utf8'));
  } catch (error) {
    console.error(error.code === 'ENOENT' ? 'Evidence ledger is missing.' : 'Evidence ledger could not be read.');
  }
  if (report && report.revision !== current) console.error('Evidence revision differs from the current source.');
  const gaps = [];
  const evidenceRoot = report ? await realpath(dirname(source)) : '';
  if (report && Object.hasOwn(report, 'runManifest') && !await validArtifact(report.runManifest, evidenceRoot)) {
    gaps.push('EVIDENCE_MANIFEST');
  }
  for (const id of accepted[gate]) {
    if (report?.revision !== current || !await validResult(report.results?.[id], evidenceRoot)) gaps.push(id);
  }
  if (gate === 'stronger') {
    let build;
    try {
      build = await deployment();
    } catch {
      gaps.push('DEPLOYMENT_ARTIFACTS');
    }
    if (build) {
      if (!build.assets.some(({ path, sha256 }) => path === 'operator-pin.bin' && sha256 !== hash(''))) {
        gaps.push('OPERATOR_PIN');
      }
      if (report?.results?.OPERATOR_ACCEPTANCE?.deploymentSha256 !== build.sha256 && !gaps.includes('OPERATOR_ACCEPTANCE')) {
        gaps.push('OPERATOR_ACCEPTANCE');
      }
      const walletUrls = new Set([build.swift.walletUrl, build.swift.legacyWalletUrl].filter(Boolean));
      if (walletUrls.size && (report?.revision !== current ||
        !await validTransfers(report.results?.SHKL_TRANSFERS, build, walletUrls, evidenceRoot))) {
        gaps.push('SHKL_TRANSFERS');
      }
    }
  }
  if (gaps.length) {
    console.error(gate + ' HOLD for ' + current);
    console.error('Missing complete evidence for ' + gaps.join(', ') + '.');
    process.exitCode = 1;
    return;
  }
  console.log(gate + ' evidence verified for ' + current);
}

try {
  await main();
} catch {
  console.error('Release evidence check could not be completed.');
  process.exitCode = 1;
}
