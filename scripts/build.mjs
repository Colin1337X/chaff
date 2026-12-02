import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const clientRoot = path.join(repoRoot, 'src', 'client');
const outputRoot = path.join(repoRoot, 'dist', 'client');
const assetsRoot = path.join(outputRoot, 'assets');
const serverOnlyPackages = new Set(['@simplewebauthn/server', 'ws']);
function walletUrl(name) {
  const value = process.env[name];
  if (!value) return '';
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) {
    throw new Error('SWIFT wallet URLs must be trusted HTTPS pages.');
  }
  return url.href;
}
const swift = { walletUrl: walletUrl('CHAFF_SWIFT_WALLET_URL'), legacyWalletUrl: walletUrl('CHAFF_SWIFT_V1_WALLET_URL') };
let operatorPin;
if (process.env.CHAFF_ADMISSION_PIN_FILE) {
  const { decode } = await import('../src/shared/encoding.js');
  operatorPin = await readFile(process.env.CHAFF_ADMISSION_PIN_FILE);
  decode('OperatorPin', operatorPin);
}

function assertBrowserGraph(metafile) {
  for (const [input, details] of Object.entries(metafile.inputs)) {
    if (input.startsWith('node:')) throw new Error(`Unexpected Node input: ${input}`);
    if (input.startsWith('src/server/')) throw new Error(`Server source in browser graph: ${input}`);
    if (/\b(?:test|tests|fixtures?)\//i.test(input)) {
      throw new Error(`Test helper included in browser graph: ${input}`);
    }
    for (const packageName of serverOnlyPackages) {
      if (input.includes(`/node_modules/${packageName}/`) || input.startsWith(`node_modules/${packageName}/`)) {
        throw new Error(`Server-only package in browser graph: ${input}`);
      }
    }
    for (const imported of details.imports) {
      const specifier = imported.path;
      if (specifier.startsWith('node:') || imported.external) {
        throw new Error(`External or Node import in browser graph: ${specifier}`);
      }
      if (specifier.includes('://')) {
        throw new Error(`External origin in browser graph: ${specifier}`);
      }
      for (const packageName of serverOnlyPackages) {
        if (specifier === packageName || specifier.startsWith(`${packageName}/`)) {
          throw new Error(`Server-only package in browser graph: ${specifier}`);
        }
      }
    }
  }
}

function entryOutput(metafile, entryPointSuffix) {
  const match = Object.entries(metafile.outputs).find(([, details]) =>
    details.entryPoint?.replaceAll('\\', '/').endsWith(entryPointSuffix),
  );
  if (!match) throw new Error(`Missing emitted entry for ${entryPointSuffix}`);
  return match[0].replaceAll('\\', '/').split('/').slice(-1)[0];
}

const workerResult = await build({
  absWorkingDir: repoRoot,
  entryPoints: { 'crypto-worker': 'src/client/crypto-worker.js' },
  bundle: true,
  entryNames: '[name]-[hash]',
  define: { __CHAFF_ADMISSION_PIN__: JSON.stringify(operatorPin?.toString('base64url') ?? '') },
  format: 'esm',
  metafile: true,
  outdir: 'dist/client/assets',
  platform: 'browser',
  target: ['es2022'],
  write: false,
});
assertBrowserGraph(workerResult.metafile);
const workerFile = entryOutput(workerResult.metafile, 'src/client/crypto-worker.js');

const mainResult = await build({
  absWorkingDir: repoRoot,
  entryPoints: { main: 'src/client/main.js' },
  bundle: true,
  define: { __CRYPTO_WORKER_URL__: JSON.stringify(`./${workerFile}`),
    __CHAFF_SWIFT_WALLET_URL__: JSON.stringify(swift.walletUrl),
    __CHAFF_SWIFT_V1_WALLET_URL__: JSON.stringify(swift.legacyWalletUrl) },
  entryNames: '[name]-[hash]',
  format: 'esm',
  metafile: true,
  outdir: 'dist/client/assets',
  platform: 'browser',
  target: ['es2022'],
  write: false,
});
assertBrowserGraph(mainResult.metafile);
const mainFile = entryOutput(mainResult.metafile, 'src/client/main.js');

const html = await readFile(path.join(clientRoot, 'index.html'), 'utf8');
const css = await readFile(path.join(clientRoot, 'styles.css'));
if (!html.includes('__MAIN_JS__') || !html.includes('__CRYPTO_WORKER_URL__')) {
  throw new Error('Missing asset placeholder in client HTML');
}
const outputHtml = html
  .replaceAll('__MAIN_JS__', `./assets/${mainFile}`)
  .replaceAll('__CRYPTO_WORKER_URL__', `./assets/${workerFile}`);

// Only validated bundles may reach the public output directory.
await rm(outputRoot, { recursive: true, force: true });
await mkdir(assetsRoot, { recursive: true });
for (const file of [...workerResult.outputFiles, ...mainResult.outputFiles]) {
  await writeFile(file.path, file.contents);
}
await writeFile(path.join(outputRoot, 'styles.css'), css);
if (operatorPin) await writeFile(path.join(outputRoot, 'operator-pin.bin'), operatorPin);
await writeFile(
  path.join(outputRoot, 'asset-manifest.json'),
  `${JSON.stringify({ main: `assets/${mainFile}`, cryptoWorker: `assets/${workerFile}`, swift }, null, 2)}\n`,
);
await writeFile(path.join(outputRoot, 'index.html'), outputHtml);

console.log(`Built dist/client/index.html with ${mainFile} and ${workerFile}`);
