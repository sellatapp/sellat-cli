/**
 * The evidence kept on this machine (`src/evidence.mjs`) and the commands that
 * use it: `trace step --evidence`, `trace evidence`, `trace pack` and `trace
 * verify <pack.zip>`. The bytes behind a step's hashes are kept here, never
 * sent; they are given back exactly, and a pack is checked without Sellat.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import {
  checkEvidence,
  evidenceDir,
  evidenceRoot,
  hashFields,
  keepEvidence,
  looksLikeZip,
  openPack,
  packEvidence,
  readIndex,
  readKept,
  readZip,
  writeZip,
} from '../src/evidence.mjs';
import { fromJsonl, readTraceFile, recordHash, sessionHash, toExport } from '../src/trace.mjs';

const bin = new URL('../bin/sellat.mjs', import.meta.url).pathname;
const sha = (data) => createHash('sha256').update(data).digest('hex');
const scratch = (prefix = 'sellat-cli-evidence-') => mkdtempSync(join(tmpdir(), prefix));
const STEP_TRACE = '11111111-1111-4111-8111-111111111111';

const PAGE = 'The page the agent read: Regulation (EU) 2023/851.';
const REPORT = 'The report the agent wrote.';
const UNBACKED = 'Reasoning nobody kept.';

/**
 * The fixture trace with content hashes in three steps — a page read (a detail
 * key), a file written (output_hash), a reasoning (a detail key, never kept) —
 * chained again so that it verifies.
 */
function evidenceTrace() {
  const records = fromJsonl(readFileSync(new URL('./fixtures/closed-trace.jsonl', import.meta.url), 'utf8'));
  records[1] = { ...records[1], action_type: 'tool_response', action_detail: { tool_name: 'open_page', response_hash: sha(PAGE) } };
  delete records[1].output_hash;
  records[2] = { ...records[2], output_hash: sha(REPORT) };
  records[3] = { ...records[3], action_detail: { decision_type: 'verdict', reasoning_hash: sha(UNBACKED) } };
  delete records[3].output_hash;
  const hashes = [];
  for (let i = 0; i < records.length; i += 1) {
    if (i > 0) records[i] = { ...records[i], prev_hash: recordHash(records[i - 1]) };
    if (i === records.length - 1) records[i] = { ...records[i], action_detail: { ...records[i].action_detail, session_hash: sessionHash(hashes), record_count: records.length } };
    hashes.push(recordHash(records[i]));
  }
  return records;
}

// --- The module ------------------------------------------------------------------

test('the content hashes of a record are its input/output hashes and every SHA-256 in its details, not session_hash', () => {
  const [, page, report, verdict, close] = evidenceTrace();
  assert.deepEqual(hashFields(page), [{ field: 'action_detail.response_hash', sha256: sha(PAGE) }]);
  assert.deepEqual(hashFields(report), [{ field: 'output_hash', sha256: sha(REPORT) }]);
  assert.deepEqual(hashFields(verdict), [{ field: 'action_detail.reasoning_hash', sha256: sha(UNBACKED) }]);
  assert.deepEqual(hashFields(close), []);
  assert.deepEqual(hashFields({ action_detail: { note: 'abc', tool_name: 'x' } }), []);
});

test('evidence is kept once, named by its hash, readable by its owner only; switched off it keeps nothing', () => {
  const env = { SELLAT_EVIDENCE_DIR: scratch() };
  const id = 'a1b2c3d4-e5f6-4890-abcd-ef1234567890';
  const first = keepEvidence(id, 1, [{ field: 'action_detail.response_hash', bytes: Buffer.from(PAGE), name: 'page.txt' }], env);
  assert.equal(first.problem, null);
  assert.equal(first.kept, 1);
  assert.equal(first.dir, evidenceDir(id, env));
  // The same page read again by a later step: one file, two entries.
  keepEvidence(id, 3, [{ field: 'action_detail.response_hash', bytes: Buffer.from(PAGE) }], env);
  // A retried step: nothing duplicated.
  keepEvidence(id, 1, [{ field: 'action_detail.response_hash', bytes: Buffer.from(PAGE), name: 'page.txt' }], env);
  const index = readIndex(first.dir, id);
  assert.equal(index.format, 'sellat-trace-evidence/1');
  assert.deepEqual(index.items.map((item) => [item.sequence, item.field, item.sha256, item.size]), [
    [1, 'action_detail.response_hash', sha(PAGE), PAGE.length],
    [3, 'action_detail.response_hash', sha(PAGE), PAGE.length],
  ]);
  assert.equal(readKept(first.dir, sha(PAGE)).toString(), PAGE);
  assert.equal(statSync(join(first.dir, 'files', sha(PAGE))).mode & 0o777, 0o600);
  assert.equal(statSync(join(first.dir, 'files')).mode & 0o777, 0o700);

  assert.equal(evidenceRoot({ SELLAT_EVIDENCE: 'off' }), null);
  assert.deepEqual(keepEvidence(id, 1, [{ field: 'output_hash', bytes: Buffer.from('x') }], { SELLAT_EVIDENCE: 'off' }), { dir: null, kept: 0, problem: null });
  // A trace id is never a path.
  assert.equal(evidenceDir('../../etc', env), null);
  assert.equal(readKept(first.dir, '../index.json'), null);
  // Writing under a file fails, and says so instead of throwing.
  const file = join(scratch(), 'a-file');
  writeFileSync(file, 'x');
  const failed = keepEvidence(id, 1, [{ field: 'output_hash', bytes: Buffer.from('x') }], { SELLAT_EVIDENCE_DIR: file });
  assert.equal(failed.kept, 0);
  assert.equal(typeof failed.problem, 'string');

  // A link or a device in the folder is not read as a kept file.
  const linked = scratch();
  mkdirSync(join(linked, 'files'));
  const target = join(scratch(), 'secret');
  writeFileSync(target, PAGE);
  symlinkSync(target, join(linked, 'files', sha(PAGE)));
  assert.equal(readKept(linked, sha(PAGE)), null);
  symlinkSync('/dev/zero', join(linked, 'files', sha('zero')));
  assert.equal(readKept(linked, sha('zero')), null);
});

test('steps kept in parallel do not lose each other\'s lines in the index', async () => {
  const dir = scratch();
  const id = 'a1b2c3d4-e5f6-4890-abcd-ef1234567890';
  const module = new URL('../src/evidence.mjs', import.meta.url).href;
  const one = (n) =>
    new Promise((resolve) => {
      const code = `import { keepEvidence } from ${JSON.stringify(module)}; const r = keepEvidence(${JSON.stringify(id)}, ${n}, [{ field: 'output_hash', bytes: Buffer.from('file ${n}') }], { SELLAT_EVIDENCE_DIR: ${JSON.stringify(dir)} }); if (r.problem) { console.error(r.problem); process.exit(1); }`;
      const child = spawn(process.execPath, ['--input-type=module', '-e', code]);
      let stderr = '';
      child.stderr.on('data', (chunk) => (stderr += chunk));
      child.on('close', (status) => resolve({ status, stderr }));
    });
  const results = await Promise.all(Array.from({ length: 24 }, (_, n) => one(n + 1)));
  assert.ok(results.every((result) => result.status === 0), results.map((result) => result.stderr).join('\n'));
  const index = readIndex(join(dir, id), id);
  assert.deepEqual(index.items.map((item) => item.sequence), Array.from({ length: 24 }, (_, n) => n + 1));
  assert.ok(!existsSync(join(dir, id, 'index.lock')));

  // A lock left by a step that was killed is taken over at once, not waited out.
  const pid = await new Promise((resolve) => {
    const child = spawn(process.execPath, ['-e', '']);
    child.on('close', () => resolve(child.pid));
  });
  writeFileSync(join(dir, id, 'index.lock'), `${pid} left-behind`);
  const started = Date.now();
  const after = keepEvidence(id, 99, [{ field: 'output_hash', bytes: Buffer.from('after the crash') }], { SELLAT_EVIDENCE_DIR: dir });
  assert.equal(after.problem, null);
  assert.ok(Date.now() - started < 2000);
  assert.ok(!existsSync(join(dir, id, 'index.lock')));
});

test('checking evidence: the file must still hash to its name, and its step must carry that hash in that field', () => {
  const records = evidenceTrace();
  const entries = records.map((record) => ({ record }));
  const files = new Map([
    [sha(PAGE), Buffer.from(PAGE)],
    [sha(REPORT), Buffer.from(REPORT)],
  ]);
  const read = (hash) => files.get(hash) ?? null;
  const index = {
    format: 'sellat-trace-evidence/1',
    trace_id: records[0].session_id,
    items: [
      { sequence: 1, field: 'action_detail.response_hash', sha256: sha(PAGE) },
      { sequence: 2, field: 'output_hash', sha256: sha(REPORT) },
    ],
  };
  const good = checkEvidence(index, entries, read);
  assert.equal(good.ok, true);
  assert.equal(good.matched, 2);
  assert.deepEqual(good.uncovered, [{ sequence: 3, field: 'action_detail.reasoning_hash', sha256: sha(UNBACKED) }]);

  // A file changed after it was kept.
  files.set(sha(REPORT), Buffer.from('edited'));
  assert.equal(checkEvidence(index, entries, read).items[1].file, 'changed');
  assert.equal(checkEvidence(index, entries, read).ok, false);
  files.delete(sha(REPORT));
  assert.equal(checkEvidence(index, entries, read).items[1].file, 'missing');
  files.set(sha(REPORT), Buffer.from(REPORT));

  // Evidence that claims another step, or another field, contradicts the trace.
  const wrong = { ...index, items: [{ sequence: 2, field: 'action_detail.response_hash', sha256: sha(PAGE) }] };
  assert.equal(checkEvidence(wrong, entries, read).items[0].step, 'differs');
  assert.equal(checkEvidence({ ...index, items: [{ sequence: 9, field: 'output_hash', sha256: sha(REPORT) }] }, entries, read).items[0].step, 'absent');

  // A step hidden on this copy cannot be compared, and is not a failure.
  const hidden = entries.map((entry, n) => (n === 1 ? { withheld: { sequence_number: 1, record_sha256: recordHash(records[1]) } } : entry));
  const report = checkEvidence(index, hidden, read);
  assert.equal(report.items[0].step, 'hidden');
  assert.equal(report.ok, true);

  // Evidence kept for another trace (or for none named) is never compared, and fails.
  for (const trace_id of ['22222222-2222-4222-8222-222222222222', undefined]) {
    const other = checkEvidence({ ...index, trace_id }, entries, read);
    assert.equal(other.ok, false);
    assert.equal(other.foreign, true);
    assert.equal(other.matched, 0);
    assert.ok(other.items.every((item) => item.step === 'other-trace'));
  }
  assert.equal(checkEvidence({ ...index, trace_id: records[0].session_id.toUpperCase() }, entries, read).ok, true);

  // A file that cannot even be unpacked fails as damaged, it does not throw.
  const broken = checkEvidence(index, entries, () => {
    throw new Error('the ZIP entry is damaged');
  });
  assert.deepEqual(broken.items.map((item) => item.file), ['damaged', 'damaged']);
  assert.equal(broken.ok, false);

  // A file named by many items is read and hashed once.
  let reads = 0;
  const counting = (hash) => {
    reads += 1;
    return read(hash);
  };
  const many = Array.from({ length: 500 }, (_, n) => ({ sequence: 100 + n, field: 'output_hash', sha256: sha(PAGE) }));
  assert.equal(checkEvidence({ ...index, items: many }, entries, counting).ok, false);
  assert.equal(reads, 1);

  // session_hash is computed over the chain, not kept: a file behind it is not evidence.
  const close = records.at(-1);
  const computed = { ...index, items: [{ sequence: records.length - 1, field: 'action_detail.session_hash', sha256: close.action_detail.session_hash }] };
  const sessionReport = checkEvidence(computed, entries, () => Buffer.from('x'));
  assert.equal(sessionReport.matched, 0);
  assert.equal(sessionReport.items[0].step, 'differs');

  // A second item for one place and field is never a match.
  const twice = checkEvidence({ ...index, items: [index.items[0], { ...index.items[0] }] }, entries, read);
  assert.deepEqual(twice.items.map((item) => item.step), ['matches', 'repeated']);
  assert.equal(twice.ok, false);

  // What an index says comes back as plain values, whatever it held.
  let deep = [];
  for (let n = 0; n < 100000; n += 1) deep = [deep];
  const plainItems = checkEvidence({ ...index, items: [{ sequence: deep, field: { x: 1 }, sha256: sha(PAGE), name: deep }] }, entries, read).items;
  assert.deepEqual(plainItems[0], { sequence: null, field: null, sha256: sha(PAGE), size: null, file: 'ok', step: 'absent' });

  // An index that lies about types never matches: a place written as text, a hash that is not one.
  const odd = checkEvidence({ ...index, items: [{ sequence: '1', field: 'action_detail.response_hash', sha256: sha(PAGE) }, { sequence: 2, field: 'output_hash', sha256: '../x' }, null] }, entries, read);
  assert.deepEqual(odd.items.map((item) => [item.file, item.step]), [['ok', 'absent'], ['missing', 'differs'], ['missing', 'absent']]);
  assert.equal(odd.ok, false);
});

test('a ZIP is written and read back byte for byte, deflated or stored; anything else is refused', () => {
  const big = Buffer.from('a'.repeat(5000));
  const binary = Buffer.from([0, 1, 2, 3, 255, 254]);
  const zip = writeZip([
    { name: 'big.txt', data: big },
    { name: 'dir/bin', data: binary },
    { name: 'empty', data: Buffer.alloc(0) },
  ]);
  assert.ok(looksLikeZip(zip));
  assert.ok(zip.length < 5000);
  const files = readZip(zip);
  assert.deepEqual([...files.keys()], ['big.txt', 'dir/bin', 'empty']);
  assert.ok(files.get('big.txt').equals(big));
  assert.ok(files.get('dir/bin').equals(binary));
  assert.equal(files.get('empty').length, 0);
  assert.throws(() => readZip(Buffer.from('not a zip at all, long enough to look')), /not a ZIP/);
  const damaged = Buffer.from(zip);
  damaged[40] ^= 0xff;
  assert.throws(() => readZip(damaged));

  // One name twice: a reader could show one and check the other.
  assert.throws(() => readZip(writeZip([{ name: 'trace.json', data: Buffer.from('a') }, { name: 'trace.json', data: Buffer.from('b') }])), /twice/);
  // A directory that points outside the file.
  const outside = Buffer.from(zip);
  outside.writeUInt32LE(0xfffffff0, outside.length - 22 + 16);
  assert.throws(() => readZip(outside), /not where its end record says/);
  // An entry that claims more bytes than the file holds.
  const one = writeZip([{ name: 'x', data: Buffer.from([1, 2, 3]) }]);
  const central = one.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  one.writeUInt32LE(0x7fffffff, central + 20);
  assert.throws(() => readZip(one), /damaged|another in the directory/);
  // A local header whose name is not the directory's: two tools would read two files.
  const renamed = writeZip([{ name: 'a', data: Buffer.from('x') }]);
  renamed[30] = 'b'.charCodeAt(0);
  assert.throws(() => readZip(renamed), /another in the directory/);
  // Encrypted entries are not read.
  const locked = writeZip([{ name: 'a', data: Buffer.from('x') }]);
  locked.writeUInt16LE(1, locked.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])) + 8);
  assert.throws(() => readZip(locked), /encrypted/);
  // Declared sizes past the cap are refused before anything is inflated.
  // (sizes changed in both headers, so that only the cap is left to catch it)
  const bomb = writeZip([{ name: 'a', data: Buffer.alloc(10) }, { name: 'b', data: Buffer.alloc(10) }]);
  for (const [signature, offset] of [[[0x50, 0x4b, 0x01, 0x02], 24], [[0x50, 0x4b, 0x03, 0x04], 22]]) {
    for (let at = bomb.indexOf(Buffer.from(signature)); at >= 0; at = bomb.indexOf(Buffer.from(signature), at + 4)) bomb.writeUInt32LE(0x7fffffff, at + offset);
  }
  assert.throws(() => readZip(bomb), /1 GB/);
  assert.throws(() => readZip(writeZip([{ name: 'trace.json', data: Buffer.alloc(100) }]), { maxSize: () => 50 }), /larger than a pack holds/);
  // Extra bytes after the end record, a comment, or an entry the directory does not name: refused.
  assert.throws(() => readZip(Buffer.concat([zip, Buffer.from('x')])), /not a ZIP|end record/);
  const commented = Buffer.from(zip);
  commented.writeUInt16LE(1, commented.length - 2);
  assert.throws(() => readZip(commented));
  const hiddenEntry = writeZip([{ name: 'a', data: Buffer.from('x') }]);
  const directoryAt = hiddenEntry.readUInt32LE(hiddenEntry.length - 22 + 16);
  const smuggled = Buffer.concat([hiddenEntry.subarray(0, directoryAt), writeZip([{ name: 'b', data: Buffer.from('y') }]).subarray(0, 32), hiddenEntry.subarray(directoryAt)]);
  smuggled.writeUInt32LE(directoryAt + 32, smuggled.length - 22 + 16);
  assert.throws(() => readZip(smuggled), /does not name/);
});

test('a pack holds the trace, the evidence, the receipts and a LEEME, and opens back to the same', () => {
  const records = evidenceTrace();
  const rows = records.map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: `p${sequence}` }));
  const traceJson = toExport({ id: records[0].session_id, name: 'Job', state: 'closed' }, rows);
  const index = { format: 'sellat-trace-evidence/1', trace_id: records[0].session_id, items: [{ sequence: 1, field: 'action_detail.response_hash', sha256: sha(PAGE), size: PAGE.length }] };
  const zip = packEvidence({ traceJson, index, read: (hash) => (hash === sha(PAGE) ? Buffer.from(PAGE) : null), receipts: '{"x":1}\n' });
  const pack = openPack(zip);
  assert.equal(pack.traceText, traceJson);
  assert.deepEqual(pack.index, index);
  assert.equal(pack.read(sha(PAGE)).toString(), PAGE);
  assert.equal(pack.read('../trace.json'), null);
  assert.equal(pack.receipts, '{"x":1}\n');
  assert.match(readZip(zip).get('LEEME.txt').toString(), /sellat-verify trace/);
  assert.equal(checkEvidence(pack.index, readTraceFile(pack.traceText).entries, pack.read).ok, true);
  assert.throws(() => openPack(writeZip([{ name: 'LEEME.txt', data: Buffer.from('x') }])), /no trace\.json/);
  // Only the names a pack has: anything else, a case variant, a backslash path, is refused before it is unpacked.
  for (const name of ['other.txt', 'Trace.json', 'evidence\\files\\' + sha(PAGE), '../../x', '/abs.txt', `evidence/files/${sha(PAGE).toUpperCase()}`]) {
    assert.throws(() => openPack(writeZip([{ name: 'trace.json', data: Buffer.from('{}') }, { name, data: Buffer.from('x') }])), /does not: refused/, name);
  }
});

// --- The commands, against a mock API ---------------------------------------------

let api;
let server;
let base;
let root;

before(async () => {
  server = createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks);
      const url = new URL(request.url, 'http://x');
      api.calls.push({ method: request.method, path: url.pathname, body });
      let answer = { status: 404, json: { error: { code: 'not_found', message: 'nope' } } };
      if (request.method === 'GET' && api.view && url.pathname === `/api/v2/traces/${api.view.id}`) {
        answer = { status: 200, json: api.view };
      } else if (request.method === 'GET' && url.pathname === `/api/v2/traces/${STEP_TRACE}`) {
        answer = { status: 200, json: { id: STEP_TRACE, name: 'Job', state: 'open', records: 1, keeps_originals: false, hidden: [], head: {}, record_list: [], next_from: null } };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${STEP_TRACE}/steps`) {
        const sent = JSON.parse(body.toString('utf8'));
        answer = {
          status: 201,
          json: {
            trace: { id: STEP_TRACE, keeps_originals: false },
            sequence: api.sequence,
            kind: 'step',
            record: { action_type: sent.action_type, outcome: 'success', prev_hash: 'a'.repeat(64) },
            record_sha256: 'b'.repeat(64),
            proof_id: 'p3',
            file: sent.file ? { id: 'file-1', name: sent.file.name, hash: sent.file.hash } : null,
          },
        };
      }
      response.statusCode = answer.status;
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify(answer.json));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

beforeEach(() => {
  api = { calls: [], view: null, sequence: 3 };
  root = scratch('sellat-cli-evidence-root-');
});

function run(...args) {
  return runWith({}, ...args);
}

function runWith(extra, ...args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], {
      env: { ...process.env, SELLAT_API_URL: base, SELLAT_API_TOKEN: 'sellat_test', SELLAT_TRACE_ID: STEP_TRACE, SELLAT_EVIDENCE_DIR: root, SELLAT_RECEIPTS: 'off', ...extra },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function fileWith(content, name = 'page.txt') {
  const file = join(scratch(), name);
  writeFileSync(file, content);
  return file;
}

const stepBody = () => JSON.parse(api.calls.find((call) => call.path.endsWith('/steps')).body.toString('utf8'));
const sentAnywhere = (text) => api.calls.some((call) => call.body.includes(text));

test('trace step --evidence puts the file\'s hash in the step and keeps the file here — its bytes are never sent', async () => {
  const page = fileWith(PAGE);
  const out = await run('trace', 'step', '--type', 'tool_response', '--detail', 'tool_name=open_page', '--evidence', `response_hash=${page}`);
  assert.equal(out.status, 0, out.stderr);
  assert.equal(stepBody().action_detail.response_hash, sha(PAGE));
  assert.ok(!sentAnywhere(PAGE));
  const dir = join(root, STEP_TRACE);
  assert.deepEqual(readIndex(dir).items.map((item) => [item.sequence, item.field, item.sha256, item.name]), [[3, 'action_detail.response_hash', sha(PAGE), 'page.txt']]);
  assert.equal(readKept(dir, sha(PAGE)).toString(), PAGE);
  assert.match(out.stdout, /evidence  1 file\(s\) kept here, not sent/);
});

test('input_hash and output_hash can be backed too; a --file is kept as the step\'s output', async () => {
  const input = fileWith('the prompt', 'prompt.txt');
  const output = fileWith('the answer', 'answer.txt');
  const out = await run('trace', 'step', '--type', 'decision', '--detail', 'decision_type=answer', '--evidence', `input_hash=${input}`, '--evidence', `output_hash=${output}`);
  assert.equal(out.status, 0, out.stderr);
  assert.equal(stepBody().input_hash, sha('the prompt'));
  assert.equal(stepBody().output_hash, sha('the answer'));

  api.calls = [];
  api.sequence = 4;
  const report = fileWith(REPORT, 'report.pdf');
  const withFile = await run('trace', 'step', '--type', 'decision', '--detail', 'decision_type=generate', '--file', report);
  assert.equal(withFile.status, 0, withFile.stderr);
  assert.equal(stepBody().file.hash, sha(REPORT));
  assert.ok(!sentAnywhere(REPORT));
  const items = readIndex(join(root, STEP_TRACE)).items;
  assert.deepEqual(items.map((item) => [item.sequence, item.field]), [[3, 'input_hash'], [3, 'output_hash'], [4, 'output_hash']]);
});

test('--no-evidence keeps nothing; a hash that contradicts its file, or two output hashes, stop the step before anything is sent', async () => {
  const page = fileWith(PAGE);
  const none = await run('trace', 'step', '--type', 'tool_response', '--detail', 'tool_name=x', '--evidence', `response_hash=${page}`, '--no-evidence');
  assert.equal(none.status, 0, none.stderr);
  assert.equal(stepBody().action_detail.response_hash, sha(PAGE));
  assert.ok(!existsSync(join(root, STEP_TRACE)));

  api.calls = [];
  const disagree = await run('trace', 'step', '--type', 'tool_response', '--detail', `response_hash=${'c'.repeat(64)}`, '--evidence', `response_hash=${page}`);
  assert.equal(disagree.status, 1);
  assert.match(disagree.stderr, /disagree/);
  assert.equal(api.calls.filter((call) => call.method === 'POST').length, 0);

  const twice = await run('trace', 'step', '--type', 'decision', '--detail', 'decision_type=x', '--hash', 'd'.repeat(64), '--evidence', `output_hash=${page}`);
  assert.equal(twice.status, 1);
  assert.match(twice.stderr, /one output hash/);

  const missing = await run('trace', 'step', '--type', 'decision', '--detail', 'decision_type=x', '--evidence', 'response_hash=/nowhere/page.txt');
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /could not read/);
  assert.equal(api.calls.filter((call) => call.method === 'POST').length, 0);
});

/** A whole closed trace served by the mock, with evidence kept for two of its three content hashes. */
function serveEvidenceTrace(hidden = []) {
  const records = evidenceTrace();
  const id = records[0].session_id;
  const rows = records.map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: `p${sequence}` }));
  api.view = { id, name: 'Fact check', state: 'closed', records: rows.length, hidden, head: { sequence: rows.length - 1, record_sha256: rows.at(-1).record_sha256 }, record_list: rows, next_from: null };
  const env = { SELLAT_EVIDENCE_DIR: root };
  keepEvidence(id, 1, [{ field: 'action_detail.response_hash', bytes: Buffer.from(PAGE), name: 'page.txt' }], env);
  keepEvidence(id, 2, [{ field: 'output_hash', bytes: Buffer.from(REPORT), name: 'report.pdf' }], env);
  return { id, dir: join(root, id) };
}

test('trace evidence lists what is kept, checks it against the trace, and gives back one step\'s exact file', async () => {
  const { id, dir } = serveEvidenceTrace();
  const list = await run('trace', 'evidence', id);
  assert.equal(list.status, 0, list.stderr + list.stdout);
  assert.match(list.stdout, /#1 +response_hash .* matches its step/);
  assert.match(list.stdout, /#2 +output_hash .* matches its step/);
  assert.match(list.stdout, /backed    2 of the 3 content hash/);
  assert.match(list.stdout, /without   #3 reasoning_hash/);

  const out = join(scratch(), 'got.txt');
  const one = await run('trace', 'evidence', id, '--step', '1', '--out', out);
  assert.equal(one.status, 0, one.stderr);
  assert.equal(readFileSync(out, 'utf8'), PAGE);
  assert.match(one.stdout, /the exact file whose SHA-256 step 1 recorded/);

  // Never over an existing file.
  const again = await run('trace', 'evidence', id, '--step', '1', '--out', out);
  assert.equal(again.status, 1);
  assert.match(again.stderr, /already exists/);

  const nothing = await run('trace', 'evidence', id, '--step', '3');
  assert.equal(nothing.status, 1);
  assert.match(nothing.stderr, /no evidence is kept for step 3/);

  // A kept file edited afterwards is caught.
  writeFileSync(join(dir, 'files', sha(REPORT)), 'edited');
  const changed = await run('trace', 'evidence', id);
  assert.equal(changed.status, 1);
  assert.match(changed.stdout, /#2 .* file changed/);
  writeFileSync(join(dir, 'files', sha(REPORT)), REPORT);

  // A file whose step says another hash is not given back as that step's evidence.
  const index = JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8'));
  index.items.push({ sequence: 2, field: 'action_detail.response_hash', sha256: sha(PAGE), size: PAGE.length });
  writeFileSync(join(dir, 'index.json'), JSON.stringify(index));
  const wrong = join(scratch(), 'wrong.txt');
  const refused = await run('trace', 'evidence', id, '--step', '2', '--field', 'response_hash', '--out', wrong);
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /does not carry this file's hash/);
  assert.ok(!existsSync(wrong));
});

test('evidence kept for another trace is not compared, and fails', async () => {
  const { id, dir } = serveEvidenceTrace();
  const index = JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8'));
  writeFileSync(join(dir, 'index.json'), JSON.stringify({ ...index, trace_id: '22222222-2222-4222-8222-222222222222' }));
  const out = await run('trace', 'evidence', id);
  assert.equal(out.status, 1);
  assert.match(out.stdout, /kept for ANOTHER trace/);
  const pack = await run('trace', 'pack', id, '--out', join(scratch(), 'p.zip'));
  assert.equal(pack.status, 1);
  assert.match(pack.stderr, /no pack was made/);
});

test('a plain --file whose copy cannot be kept warns and still succeeds; asked-for evidence that cannot be kept is exit 3', async () => {
  const blocked = join(scratch(), 'a-file');
  writeFileSync(blocked, 'x');
  const report = fileWith(REPORT, 'report.pdf');
  const plainFile = await runWith({ SELLAT_EVIDENCE_DIR: blocked }, 'trace', 'step', '--type', 'decision', '--detail', 'decision_type=generate', '--file', report);
  assert.equal(plainFile.status, 0, plainFile.stderr);
  assert.match(plainFile.stderr, /warning: the evidence was not kept/);
  const asked = await runWith({ SELLAT_EVIDENCE_DIR: blocked }, 'trace', 'step', '--type', 'tool_response', '--detail', 'tool_name=x', '--evidence', `response_hash=${fileWith(PAGE)}`);
  assert.equal(asked.status, 3);
});

test('a detail key that objects already have is still a key: --evidence constructor=<file>', async () => {
  const page = fileWith(PAGE);
  const out = await run('trace', 'step', '--type', 'tool_response', '--detail', 'tool_name=x', '--evidence', `constructor=${page}`);
  assert.equal(out.status, 0, out.stderr);
  assert.equal(stepBody().action_detail.constructor, sha(PAGE));
});

test('trace pack makes one ZIP that trace verify checks offline, evidence included; a hidden step takes its evidence out', async () => {
  const { id } = serveEvidenceTrace();
  const zipPath = join(scratch(), 'pack.zip');
  const made = await run('trace', 'pack', id, '--out', zipPath);
  assert.equal(made.status, 0, made.stderr + made.stdout);
  assert.match(made.stdout, /saved .*pack\.zip .*2 evidence file\(s\)/);
  const files = readZip(readFileSync(zipPath));
  assert.ok(files.has('trace.json') && files.has('LEEME.txt') && files.has('evidence/index.json'));
  assert.equal(files.get(`evidence/files/${sha(PAGE)}`).toString(), PAGE);
  // Local file names stay on this machine.
  assert.ok(!files.get('evidence/index.json').toString().includes('page.txt'));
  assert.ok(!files.get('evidence/index.json').toString().includes('report.pdf'));

  const checked = await run('trace', 'verify', zipPath);
  assert.notEqual(checked.status, 1, checked.stdout + checked.stderr);
  assert.match(checked.stdout, /evidence  2 file\(s\): every one is the file its step recorded/);

  // The same pack with a file swapped: the check breaks.
  const swapped = new Map(files);
  swapped.set(`evidence/files/${sha(PAGE)}`, Buffer.from('another page'));
  const forged = join(scratch(), 'forged.zip');
  writeFileSync(forged, writeZip([...swapped].map(([name, data]) => ({ name, data }))));
  const caught = await run('trace', 'verify', forged);
  assert.equal(caught.status, 1);
  assert.match(caught.stdout, /file changed/);

  // Hidden on the link: the pack writes the step as the link does, without its evidence.
  serveEvidenceTrace([1]);
  const hiddenZip = join(scratch(), 'hidden.zip');
  const hidden = await run('trace', 'pack', id, '--out', hiddenZip);
  assert.equal(hidden.status, 0, hidden.stderr + hidden.stdout);
  const inside = readZip(readFileSync(hiddenZip));
  assert.ok(!inside.has(`evidence/files/${sha(PAGE)}`));
  assert.ok(!inside.get('trace.json').toString().includes(sha(PAGE)));
  assert.match(hidden.stdout, /steps 1 as on the link/);

  // A place written as text in the local index does not slip a hidden step's file into the pack.
  const dir = join(root, id);
  const index = JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8'));
  index.items = index.items.map((item) => (item.sequence === 1 ? { ...item, sequence: '1' } : item));
  writeFileSync(join(dir, 'index.json'), JSON.stringify(index));
  const textZip = join(scratch(), 'text.zip');
  const text = await run('trace', 'pack', id, '--out', textZip);
  assert.equal(text.status, 0, text.stderr + text.stdout);
  assert.ok(!readZip(readFileSync(textZip)).has(`evidence/files/${sha(PAGE)}`));

  // Never over an existing file; a pack is checked alone, not with --dir.
  const over = await run('trace', 'pack', id, '--out', textZip);
  assert.equal(over.status, 1);
  assert.match(over.stderr, /already exists/);
  const both = await run('trace', 'verify', zipPath, '--dir', dir);
  assert.equal(both.status, 2);
});

test('a pack whose kept files contradict their steps is not made', async () => {
  const { id, dir } = serveEvidenceTrace();
  writeFileSync(join(dir, 'files', sha(REPORT)), 'edited');
  const zipPath = join(scratch(), 'bad.zip');
  const made = await run('trace', 'pack', id, '--out', zipPath);
  assert.equal(made.status, 1);
  assert.match(made.stderr, /no pack was made/);
  assert.ok(!existsSync(zipPath));
});

test('trace verify --dir checks a trace.json against an evidence folder', async () => {
  const { id, dir } = serveEvidenceTrace();
  const records = evidenceTrace();
  const rows = records.map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: null }));
  const traceFile = join(scratch(), 'trace.json');
  writeFileSync(traceFile, toExport({ id, name: 'Fact check', state: 'closed' }, rows));
  const out = await run('trace', 'verify', traceFile, '--dir', dir);
  assert.notEqual(out.status, 1, out.stdout + out.stderr);
  assert.match(out.stdout, /backed    2 of the 3/);
});
