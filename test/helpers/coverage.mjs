import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { randomUUID, createHash } from 'node:crypto';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import instrument from 'istanbul-lib-instrument';

export const root = fileURLToPath(new URL('../../', import.meta.url));
export const coverageDirectory = process.env.CHAFF_COVERAGE_DIR && resolve(process.env.CHAFF_COVERAGE_DIR);
const instrumenter = instrument.createInstrumenter({ esModules: true, coverageVariable: '__chaffCoverage__',
  coverageGlobalScope: 'globalThis', coverageGlobalScopeFunc: false });

export function sourceId(path) {
  const name = relative(root, path).split(sep).join('/');
  return /^(?:src\/.+\.js|scripts\/.+\.mjs)$/.test(name) ? name : undefined;
}

export function instrumentSource(source, name) {
  const cache = join(coverageDirectory, 'instrumented');
  const key = createHash('sha256').update(name).update('\0').update(source).digest('hex');
  const path = join(cache, key + '.js');
  try {
    return readFileSync(path, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const result = instrumenter.instrumentSync(source, name);
  mkdirSync(cache, { recursive: true });
  // A uniquely named temporary file keeps concurrent test processes from reading half a transform.
  const temporary = path + '.' + randomUUID();
  writeFileSync(temporary, result, { flag: 'wx' });
  try {
    renameSync(temporary, path);
  } catch (error) {
    unlinkSync(temporary);
    if (error.code !== 'EEXIST' && error.code !== 'EPERM') throw error;
  }
  return result;
}

export function emptyCoverage(name) {
  instrumenter.instrumentSync(readFileSync(join(root, name), 'utf8'), name);
  return instrumenter.lastFileCoverage();
}

export const browserCoveragePlugins = coverageDirectory ? [{
  name: 'chaff-test-coverage',
  setup(build) {
    build.onLoad({ filter: /\.js$/ }, async ({ path }) => {
      const name = sourceId(path);
      if (name) return { contents: instrumentSource(await readFile(path, 'utf8'), name), loader: 'js' };
    });
  },
}] : [];

export const coverageWorkerBanner = coverageDirectory ? { js: `
  const chaffCoverageChannel = new BroadcastChannel('chaff-test-worker-coverage');
  const chaffWorkerClose = self.close.bind(self);
  self.close = () => {
    chaffCoverageChannel.postMessage(globalThis.__chaffCoverage__);
    chaffWorkerClose();
  };
` } : undefined;

export async function trackWorkerCoverage(context) {
  if (!coverageDirectory) return;
  await context.exposeBinding('reportChaffWorkerCoverage', (_source, data) => writeCoverage('chromium', data));
  await context.addInitScript(() => {
    const channel = new BroadcastChannel('chaff-test-worker-coverage');
    channel.onmessage = ({ data }) => { void globalThis.reportChaffWorkerCoverage(data); };
    addEventListener('pagehide', () => channel.close(), { once: true });
  });
}

export function writeCoverage(kind, data, id = randomUUID()) {
  if (data && Object.keys(data).length > 0) {
    mkdirSync(coverageDirectory, { recursive: true });
    writeFileSync(join(coverageDirectory, `${kind}-${id}.json`), JSON.stringify(data));
  }
}

export async function captureBrowser(page) {
  if (!coverageDirectory) return;
  for (const target of [page, ...page.workers()]) {
    try {
      writeCoverage('chromium', await target.evaluate(() => globalThis.__chaffCoverage__));
    } catch (error) {
      if (target === page ? !page.isClosed() : page.workers().includes(target)) throw error;
    }
  }
}

export async function closeBrowser(context) {
  try {
    if (coverageDirectory) await Promise.all(context.pages().map(captureBrowser));
  } finally {
    await context.close();
  }
}
