import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isMainThread } from 'node:worker_threads';

if (!isMainThread) {
  const { CHAFF_TEST_CRASH_POINT: point, CHAFF_TEST_CRASH_APP: appPath, CHAFF_GUARD_PATH: guardPath,
    CHAFF_TEST_CRASH_MARKER: marker } = process.env;
  const exec = DatabaseSync.prototype.exec;
  let guardCommitted = false;

  function stop(at) {
    if (point !== at) return;
    writeFileSync(marker, at);
    process.kill(process.pid, 'SIGKILL');
  }

  DatabaseSync.prototype.exec = function (sql) {
    if (sql !== 'COMMIT') return exec.call(this, sql);
    const path = this.location();
    if (path && resolve(path) === resolve(guardPath)) {
      stop('before-guard');
      const result = exec.call(this, sql);
      guardCommitted = true;
      stop('after-guard');
      return result;
    }
    if (guardCommitted && path && resolve(path) === resolve(appPath)) {
      stop('before-app');
      const result = exec.call(this, sql);
      guardCommitted = false;
      stop('after-app');
      return result;
    }
    return exec.call(this, sql);
  };
}
