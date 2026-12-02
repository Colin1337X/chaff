import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { MessagePort, isMainThread } from 'node:worker_threads';
import { closeDb } from '../../src/server/db.js';

if (isMainThread) {
  const delay = monitorEventLoopDelay({ resolution: 20 });
  const pending = new Map();
  let observedPort;
  let queueHighWater = 0;
  let rssHighWater = 0;
  let sessionLookupHighWaterMs = 0;
  let started = performance.now();
  let cpuStart = process.cpuUsage();
  const originalPost = MessagePort.prototype.postMessage;
  // Observe only the test service's request side of the DB mailbox. The same
  // production send and reply handlers still admit and execute every operation.
  MessagePort.prototype.postMessage = function (message, ...args) {
    if (message && Number.isSafeInteger(message.id) && typeof message.op === 'string'
      && message.input instanceof Uint8Array) {
      if (!observedPort) {
        observedPort = this;
        this.on('message', (reply) => {
          const postedAt = pending.get(reply.id);
          if (postedAt !== null && postedAt !== undefined) {
            sessionLookupHighWaterMs = Math.max(sessionLookupHighWaterMs, performance.now() - postedAt);
          }
          pending.delete(reply.id);
        });
      }
      if (observedPort === this) {
        pending.set(message.id, message.op === '@session' ? performance.now() : null);
        queueHighWater = Math.max(queueHighWater, pending.size);
      }
    }
    return originalPost.call(this, message, ...args);
  };

  delay.enable();
  const sampler = setInterval(() => {
    rssHighWater = Math.max(rssHighWater, process.memoryUsage.rss());
  }, 500);
  sampler.unref();

  process.on('message', async ({ id, action }) => {
    if (action === 'stop') {
      await closeDb();
      process.exit(0);
    }
    if (action === 'begin') {
      delay.reset();
      started = performance.now();
      cpuStart = process.cpuUsage();
      rssHighWater = process.memoryUsage.rss();
      sessionLookupHighWaterMs = 0;
    }
    if (action === 'gc') globalThis.gc();
    process.send({ id, ...process.memoryUsage(), queue: pending.size, queueHighWater,
      rssHighWater: Math.max(rssHighWater, process.memoryUsage.rss()),
      p95Ms: delay.percentile(95) / 1e6, elapsedMs: Math.round(performance.now() - started),
      sessionLookupHighWaterMs: Math.round(sessionLookupHighWaterMs), cpu: process.cpuUsage(cpuStart) });
  });
}
