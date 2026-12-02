import { DatabaseSync } from 'node:sqlite';
import { isMainThread } from 'node:worker_threads';

if (!isMainThread) {
  const prepare = DatabaseSync.prototype.prepare;
  DatabaseSync.prototype.prepare = function (sql) {
    if (sql === 'INSERT INTO objects VALUES (?,?,?,?,?,?,?,?,?,?,?,3,NULL)') {
      const { page_count } = prepare.call(this, 'PRAGMA page_count').get();
      this.exec('PRAGMA max_page_count=' + page_count);
    }
    return prepare.call(this, sql);
  };
}
