import { once } from 'node:events';
import { ChaffError } from '../shared/errors.js';
import { closeDb } from './db.js';
import { createServer } from './http.js';

if (import.meta.main) {
  let server;
  try {
    const port = Number(process.env.CHAFF_PORT ?? '8787');
    server = await createServer({
      origin: process.env.CHAFF_ORIGIN,
      rpId: process.env.CHAFF_RP_ID,
      dbPath: process.env.CHAFF_DB_PATH,
      port,
      requireBuiltPin: true,
    });
    server.listen(port, '127.0.0.1');
    await once(server, 'listening');
    console.log('Chaff accounts API listening on loopback.');
    const stop = async () => {
      process.off('SIGINT', handleSignal);
      process.off('SIGTERM', handleSignal);
      const closed = once(server, 'close');
      server.close();
      await closed;
      await closeDb();
    };
    const handleSignal = () => {
      void stop().catch(() => { process.exitCode = 1; });
    };
    process.once('SIGINT', handleSignal);
    process.once('SIGTERM', handleSignal);
  } catch (error) {
    const code = error instanceof ChaffError ? error.code : 'UNAVAILABLE';
    console.error('Chaff startup failed (' + code + ').');
    if (server?.listening) server.close();
    await closeDb().catch(() => {});
    process.exitCode = 1;
  }
}
