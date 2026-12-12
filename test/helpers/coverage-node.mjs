import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { workerData } from 'node:worker_threads';
import { coverageDirectory, instrumentSource, root, sourceId, writeCoverage } from './coverage.mjs';

if (coverageDirectory) {
  registerHooks({
    load(url, context, nextLoad) {
      const loaded = nextLoad(url, context);
      if (!url.startsWith('file:') || loaded.format !== 'module') return loaded;
      const path = fileURLToPath(url);
      let name = sourceId(path);
      const script = basename(path);
      if (!name && script !== 'build.mjs' && script !== 'release-check.mjs') return loaded;
      const source = typeof loaded.source === 'string' ? loaded.source : Buffer.from(loaded.source).toString('utf8');
      if (!name) {
        // Scaffold tests execute byte-identical CLI copies with isolated fixtures.
        name = 'scripts/' + script;
        if (readFileSync(join(root, name), 'utf8') !== source) return loaded;
      }
      return { ...loaded, source: instrumentSource(source, name) };
    },
  });

  const id = randomUUID();
  const capture = () => writeCoverage('node', globalThis.__chaffCoverage__, id);
  process.on('exit', capture);
  // The app can terminate its database worker as soon as it acknowledges close.
  const port = workerData?.port;
  if (port) {
    let closing;
    port.on('message', ({ op }) => { closing = op === 'close'; });
    const post = port.postMessage;
    port.postMessage = function (...args) {
      if (closing) capture();
      return post.apply(this, args);
    };
  }
}
