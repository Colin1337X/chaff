import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readFileSync, readSync, realpathSync, accessSync } from 'node:fs';
import { dirname, isAbsolute, join, relative } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { ChaffError } from '../src/shared/errors.js';

const migrations = [
  new URL('../migrations/001_initial.sql', import.meta.url),
  new URL('../migrations/002_cohorts.sql', import.meta.url),
  new URL('../migrations/003_admission.sql', import.meta.url),
];
const repository = fileURLToPath(new URL('../', import.meta.url));
const version = migrations.length;
const createGuard = 'CREATE TABLE guarded_state ('
  + 'singleton INTEGER PRIMARY KEY CHECK (singleton = 1), '
  + 'installationId BLOB NOT NULL CHECK (length(installationId) = 32), '
  + 'counter INTEGER NOT NULL CHECK (counter >= 0), '
  + 'lastOpDigest BLOB NOT NULL CHECK (length(lastOpDigest) = 64)) STRICT';

function requireCheck(condition, code = 'UNAVAILABLE') {
  if (!condition) throw new ChaffError(code);
}

function within(parent, path) {
  const child = relative(parent, path);
  return child === '' || (!isAbsolute(child) && !/^\.{2}(?:[\\/]|$)/.test(child));
}

function checkPrivatePath(path) {
  for (const directory of ['dist/client', 'src/client']) {
    const publicRoot = join(repository, directory);
    requireCheck(!within(publicRoot, path), 'INVALID');
    if (existsSync(publicRoot)) requireCheck(!within(realpathSync(publicRoot), path), 'INVALID');
  }
}

function checkPaths(appPath, guardPath) {
  requireCheck(typeof appPath === 'string' && typeof guardPath === 'string'
    && isAbsolute(appPath) && isAbsolute(guardPath), 'INVALID');
  const resolveParent = (path) => {
    const name = relative(dirname(path), path);
    requireCheck(name && name !== '..' && !/[\\/:]/.test(name) && !/[. ]$/.test(name), 'INVALID');
    const resolved = join(realpathSync(dirname(path)), name);
    checkPrivatePath(resolved);
    return resolved;
  };
  const app = resolveParent(appPath);
  const guard = resolveParent(guardPath);
  const canonical = (path) => process.platform === 'win32' ? path.toLowerCase() : path;
  const appName = canonical(app);
  const guardName = canonical(guard);
  requireCheck(appName !== guardName && !['-wal', '-shm', '-journal'].some(
    (suffix) => appName + suffix === guardName || guardName + suffix === appName,
  ), 'INVALID');
  return { app, guard };
}

function checkWindowsAcl(paths) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$env:PSModulePath = Join-Path $PSHOME 'Modules'",
    '$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
    "$trusted = @($me, 'S-1-5-18', 'S-1-5-32-544')",
    'foreach ($path in (ConvertFrom-Json $env:CHAFF_CHECK_ACL_PATHS)) {',
    '  $acl = Get-Acl -LiteralPath $path',
    '  if ($trusted -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { exit 1 }',
    '  $item = Get-Item -LiteralPath $path',
    '  $writes = [System.Security.AccessControl.FileSystemRights]"WriteData,AppendData,WriteExtendedAttributes,DeleteSubdirectoriesAndFiles,WriteAttributes,Delete,ChangePermissions,TakeOwnership"',
    '  $reads = [System.Security.AccessControl.FileSystemRights]"ReadData,ReadExtendedAttributes,ReadAttributes,ExecuteFile"',
    '  $fileRights = $writes -bor $reads',
    '  if ($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {',
    '    $applies = ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0',
    '    $filesInherit = ($_.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -ne 0',
    '    $rights = if ($item.PSIsContainer -and -not $filesInherit) { $writes } else { $fileRights }',
    '    $_.AccessControlType -eq "Allow" -and ($applies -or $filesInherit) -and',
    '      $trusted -notcontains $_.IdentityReference.Value -and ($_.FileSystemRights -band $rights) -ne 0',
    '  }) { exit 1 }',
    '}',
  ].join('\n');
  // Only fixed script text is interpreted. Paths are passed as data and read literally.
  const systemRoot = process.env.SystemRoot ?? process.env.SYSTEMROOT;
  execFileSync(join(systemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe'), [
    '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64'),
  ], {
    env: { SystemRoot: systemRoot, TEMP: process.env.TEMP, CHAFF_CHECK_ACL_PATHS: JSON.stringify(paths) },
    windowsHide: true, stdio: 'ignore', timeout: 10000,
  });
}

function checkFilePermissions(paths, readOnly = false) {
  const files = [];
  const directories = new Set();
  for (const path of paths) {
    const file = lstatSync(path);
    requireCheck(file.isFile() && !file.isSymbolicLink() && file.nlink === 1);
    accessSync(path, readOnly ? constants.R_OK : constants.R_OK | constants.W_OK);
    files.push(path);
    directories.add(dirname(path));
    for (const suffix of ['-wal', '-shm', '-journal']) {
      try {
        lstatSync(path + suffix);
      } catch (error) {
        if (error.code === 'ENOENT') continue;
        throw error;
      }
      const sidecar = lstatSync(path + suffix);
      requireCheck(sidecar.isFile() && !sidecar.isSymbolicLink() && sidecar.nlink === 1);
      files.push(path + suffix);
    }
  }
  if (process.platform === 'win32') {
    checkWindowsAcl([...files, ...directories]);
    return;
  }
  const uid = process.getuid();
  for (const path of files) {
    const file = lstatSync(path);
    requireCheck(file.uid === uid && (file.mode & 0o077) === 0);
  }
  for (const path of directories) {
    const directory = lstatSync(path);
    requireCheck(directory.uid === uid && (directory.mode & 0o022) === 0);
  }
}

export function readPrivateFile(path, length) {
  requireCheck(typeof path === 'string' && isAbsolute(path), 'INVALID');
  const actual = realpathSync(path);
  checkPrivatePath(actual);
  const supplied = lstatSync(path);
  requireCheck(supplied.isFile() && supplied.nlink === 1 && supplied.size === length);
  checkFilePermissions([actual], true);
  const descriptor = openSync(actual, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  const bytes = Buffer.alloc(length);
  try {
    const opened = fstatSync(descriptor);
    requireCheck(opened.isFile() && opened.nlink === 1 && opened.size === length
      && opened.ino === supplied.ino && opened.dev === supplied.dev);
    let offset = 0;
    while (offset < length) {
      const count = readSync(descriptor, bytes, offset, length - offset);
      requireCheck(count > 0);
      offset += count;
    }
    return bytes;
  } catch (error) {
    bytes.fill(0);
    throw error;
  } finally {
    closeSync(descriptor);
  }
}

export function privateOutputDirectory(path) {
  requireCheck(typeof path === 'string' && isAbsolute(path) && lstatSync(path).isDirectory(), 'INVALID');
  const actual = realpathSync(path);
  checkPrivatePath(actual);
  if (process.platform === 'win32') checkWindowsAcl([actual]);
  else {
    const stat = lstatSync(actual);
    requireCheck(stat.uid === process.getuid() && (stat.mode & 0o077) === 0);
  }
  return actual;
}

function expectPragma(db, name, value) {
  // All call sites pass fixed, program-owned PRAGMA names.
  const row = db.prepare('PRAGMA ' + name).get();
  requireCheck(Object.values(row)[0] === value);
}

function openDatabase(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; '
      + 'PRAGMA busy_timeout=2000; PRAGMA temp_store=MEMORY');
    expectPragma(db, 'foreign_keys', 1);
    expectPragma(db, 'journal_mode', 'wal');
    expectPragma(db, 'synchronous', 2);
    expectPragma(db, 'busy_timeout', 2000);
    expectPragma(db, 'temp_store', 2);
    requireCheck(db.prepare('PRAGMA integrity_check(1)').get().integrity_check === 'ok');
    requireCheck(db.prepare('PRAGMA foreign_key_check').get() === undefined);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function schema(db) {
  return JSON.stringify(db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema "
    + "WHERE name NOT LIKE 'sqlite_%' ORDER BY name").all());
}

function expectedSchema(sql) {
  const memory = new DatabaseSync(':memory:');
  try {
    memory.exec(sql);
    return schema(memory);
  } finally {
    memory.close();
  }
}

function checkPair(app, guard, appliedVersion) {
  expectPragma(app, 'user_version', appliedVersion);
  expectPragma(guard, 'user_version', 1);
  const contents = migrations.slice(0, appliedVersion).map((file) => readFileSync(file));
  requireCheck(schema(app) === expectedSchema(contents.map((bytes) => bytes.toString('utf8')).join('\n')));
  requireCheck(schema(guard) === expectedSchema(createGuard));
  const applied = app.prepare('SELECT version, digest FROM schema_version ORDER BY version').all();
  requireCheck(applied.length === appliedVersion && applied.every(({version, digest}, index) =>
    version === index + 1 && timingSafeEqual(digest, createHash('sha3-512').update(contents[index]).digest())));
  const appState = app.prepare('SELECT * FROM guarded_state WHERE singleton = 1');
  const guardState = guard.prepare('SELECT * FROM guarded_state WHERE singleton = 1');
  appState.setReadBigInts(true);
  guardState.setReadBigInts(true);
  const state = appState.get();
  const ledger = guardState.get();
  requireCheck(state && ledger && state.installationId.some((octet) => octet !== 0)
    && timingSafeEqual(state.installationId, ledger.installationId) && state.counter === ledger.counter
    && timingSafeEqual(state.lastOpDigest, ledger.lastOpDigest));
}

export function openPair(appPath, guardPath, upgrade = false) {
  const paths = checkPaths(appPath, guardPath);
  checkFilePermissions([paths.app, paths.guard]);
  let app;
  let guard;
  try {
    app = openDatabase(paths.app);
    guard = openDatabase(paths.guard);
    if (upgrade) {
      const previous = app.prepare('PRAGMA user_version').get().user_version;
      requireCheck(previous > 0 && previous <= version);
      checkPair(app, guard, previous);
      if (previous < version) {
        app.exec('BEGIN IMMEDIATE');
        try {
          applyMigrations(app, previous);
          app.exec('COMMIT');
        } catch (error) {
          app.exec('ROLLBACK');
          throw error;
        }
      }
    }
    checkPair(app, guard, version);
    return { app, guard };
  } catch (error) {
    app?.close();
    guard?.close();
    throw error;
  }
}

function applyMigrations(db, previous) {
  for (let index = previous; index < migrations.length; index++) {
    const sql = readFileSync(migrations[index]);
    db.exec(sql.toString('utf8'));
    db.prepare('INSERT INTO schema_version VALUES (?, ?, ?)').run(
      index + 1, createHash('sha3-512').update(sql).digest(), Date.now(),
    );
    db.exec('PRAGMA user_version=' + (index + 1));
  }
}

function initialize(appPath, guardPath) {
  const { app, guard } = checkPaths(appPath, guardPath);
  requireCheck(!existsSync(app) && !existsSync(guard), 'CONFLICT');
  for (const path of [app, guard]) {
    // An existing file, including a dangling symlink, can never be initialized over.
    closeSync(openSync(path, 'wx', 0o600));
  }
  checkFilePermissions([app, guard]);
  const installationId = randomBytes(32);
  const initialDigest = Buffer.alloc(64);
  const write = (path, statement) => {
    const db = openDatabase(path);
    try {
      db.exec('BEGIN IMMEDIATE');
      statement(db);
      db.prepare('INSERT INTO guarded_state VALUES (1, ?, 0, ?)').run(installationId, initialDigest);
      db.exec('COMMIT');
    } finally {
      db.close();
    }
  };
  write(guard, (db) => db.exec(createGuard + '; PRAGMA user_version=1'));
  write(app, (db) => applyMigrations(db, 0));
}

if (import.meta.main) {
  try {
    const args = process.argv.slice(2);
    const init = args[0] === '--init';
    const path = (init ? args[1] : args[0]) ?? process.env.CHAFF_DB_PATH;
    requireCheck(args.length <= (init ? 2 : 1), 'INVALID');
    if (init) initialize(path, process.env.CHAFF_GUARD_PATH);
    const { app, guard } = openPair(path, process.env.CHAFF_GUARD_PATH, true);
    app.close();
    guard.close();
    console.log('Chaff schema and guard pair verified.');
  } catch (error) {
    const code = error instanceof ChaffError ? error.code : 'UNAVAILABLE';
    console.error('Chaff migration failed (' + code + ').');
    process.exitCode = 1;
  }
}
