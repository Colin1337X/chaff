import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import coverage from 'istanbul-lib-coverage';
import { coverageDirectory, emptyCoverage, root, sourceId } from './coverage.mjs';

const bucket = { node: coverage.createCoverageMap(), chromium: coverage.createCoverageMap() };
const sources = ['src', 'scripts'].flatMap((dir) =>
  readdirSync(join(root, dir), { withFileTypes: true, recursive: true })
    .filter((item) => item.isFile()).map((item) => sourceId(join(item.parentPath, item.name))).filter(Boolean)).sort();

for (const filename of readdirSync(coverageDirectory)) {
  const kind = /^(node|chromium)-.+\.json$/.exec(filename)?.[1];
  if (!kind) continue;
  const fragment = JSON.parse(readFileSync(join(coverageDirectory, filename), 'utf8'));
  for (const [name, entry] of Object.entries(fragment)) {
    if (!sources.includes(name) || name !== entry.path) throw new Error('Unexpected coverage source ' + name);
    bucket[kind].addFileCoverage(entry);
  }
}

for (const [kind, files] of Object.entries({ node: ['src/server/db-worker.js'],
  chromium: ['src/client/main.js', 'src/client/crypto-worker.js'] })) {
  for (const file of files) {
    if (!bucket[kind].files().includes(file) || bucket[kind].fileCoverageFor(file).toSummary().lines.covered === 0) {
      throw new Error(`Missing ${kind} coverage for ${file}`);
    }
  }
}

const contributors = Object.fromEntries(Object.entries(bucket)
  .map(([kind, map]) => [kind, map.getCoverageSummary().lines.covered]));
const combined = coverage.createCoverageMap(bucket.node.toJSON());
combined.merge(bucket.chromium);
for (const file of sources) {
  if (!combined.files().includes(file)) combined.addFileCoverage(emptyCoverage(file));
}

const lcov = [];
const files = [];
for (const file of sources) {
  const result = combined.fileCoverageFor(file);
  const lines = result.toSummary().lines;
  files.push({ file, ...lines, uncovered: result.getUncoveredLines() });
  lcov.push('SF:' + file);
  for (const [line, hits] of Object.entries(result.getLineCoverage())) lcov.push(`DA:${line},${Number(hits > 0)}`);
  lcov.push('LF:' + lines.total, 'LH:' + lines.covered, 'end_of_record');
}
const lines = combined.getCoverageSummary().lines;
writeFileSync(join(coverageDirectory, 'coverage.lcov'), lcov.join('\n') + '\n');
writeFileSync(join(coverageDirectory, 'summary.json'), JSON.stringify({ lines, contributors, files }, null, 2) + '\n');
console.log(`Combined line coverage **${lines.pct}%** (${lines.covered}/${lines.total}) across ${files.length} JavaScript files.`);
console.log(`Node covered ${contributors.node} lines and Chromium covered ${contributors.chromium} lines. Shared lines count once.`);
for (const file of files.sort((a, b) => (b.total - b.covered) - (a.total - a.covered)).slice(0, 10)) {
  console.log(`${file.file} ${file.pct}% (${file.total - file.covered} uncovered lines)`);
}
