import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isMainThread } from 'node:worker_threads';

if (!isMainThread) {
  const { point, appPath, marker, prefix, archive } = JSON.parse(process.env.CHAFF_TEST_MUTATION_CRASH);
  const prepare = DatabaseSync.prototype.prepare;
  const exec = DatabaseSync.prototype.exec;
  const isApp = (db) => db.location() && resolve(db.location()) === resolve(appPath);
  let matched = false;

  function stop(at) {
    if (point !== at) return;
    writeFileSync(marker, at, { flag: 'wx' });
    process.kill(process.pid, 'SIGKILL');
  }

  DatabaseSync.prototype.prepare = function (sql) {
    const statement = prepare.call(this, sql);
    if (!sql.startsWith(prefix) || !isApp(this)) return statement;
    const run = statement.run;
    statement.run = function (...args) {
      const scoped = !archive || Buffer.from(args[1]).toString('hex') === archive;
      if (scoped) stop('before-write');
      const result = run.apply(this, args);
      if (scoped && result.changes) {
        matched = true;
        stop('after-write');
      }
      return result;
    };
    return statement;
  };

  DatabaseSync.prototype.exec = function (sql) {
    if (!matched || !isApp(this)) return exec.call(this, sql);
    if (sql === 'COMMIT') stop('before-commit');
    const result = exec.call(this, sql);
    if (sql === 'COMMIT') stop('after-commit');
    if (sql === 'ROLLBACK' || sql === 'COMMIT') matched = false;
    return result;
  };
}
