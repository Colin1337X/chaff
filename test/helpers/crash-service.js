import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { createServer } from '../../src/server/http.js';
import { listenTestService } from './service.js';

export function spawnService(t, dbPath, args = [], env = process.env) {
  const child = spawn(process.execPath, [...args, fileURLToPath(import.meta.url), dbPath], {
    stdio: ['ignore', 'ignore', 'ignore', 'ipc'], env,
  });
  const done = once(child, 'exit');
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await done;
  });
  return { child, done };
}

export async function startChild(t, dbPath, args = [], env = process.env) {
  const { child, done } = spawnService(t, dbPath, args, env);
  const [{ port }] = await Promise.race([
    once(child, 'message'),
    done.then(() => { throw new Error('Child exited during startup'); }),
  ]);
  assert.ok(Number.isInteger(port));
  return { child, done, address: 'http://127.0.0.1:' + port };
}

if (import.meta.main) {
  const server = await createServer({
    origin: 'https://localhost', rpId: 'localhost', dbPath: process.argv[2], port: 8787,
  });
  const port = await listenTestService(server);
  process.send({ port });
}
