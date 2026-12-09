/**
 * Receipts and the signer's refusals, in the client and in the commands
 * (SELLAT-TRACE.md §11 in sellat-app).
 *
 * The signed records are real ones: a trace recorded on Sellat's staging
 * server and signed by its key in Scaleway Key Manager
 * (`fixtures/signed-staging-2026-12-04.json`). Nobody here can sign another
 * record with that key, which is the point: a trace that differs from a
 * receipt cannot be faked in a test, so it is shown cut short instead.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { createClient, SellatApiError, SIGNING_ATTEMPTS } from '../src/api.mjs';
import { keepReceipt, readReceipts, receiptsDir, receiptsPath } from '../src/receipts.mjs';
import { packEvidence } from '../src/evidence.mjs';
import { jcs, recordHash, toExport } from '../src/trace.mjs';

const bin = new URL('../bin/sellat.mjs', import.meta.url).pathname;
const STAGING = JSON.parse(readFileSync(new URL('./fixtures/signed-staging-2026-12-04.json', import.meta.url), 'utf8'));
const RECORDS = STAGING.records;
const TRACE = RECORDS[0].session_id;
const scratch = () => mkdtempSync(join(tmpdir(), 'sellat-cli-receipts-'));

// --- The receipts file ---------------------------------------------------------------

test('a receipt is kept once, in a file only its owner reads; an unsigned record is not a receipt', () => {
  const env = { SELLAT_RECEIPTS_DIR: join(scratch(), 'receipts') };
  const first = keepReceipt(TRACE, RECORDS[0], env);
  assert.equal(first.kept, true);
  assert.equal(first.path, join(env.SELLAT_RECEIPTS_DIR, `${TRACE}.jsonl`));
  assert.equal(statSync(first.path).mode & 0o777, 0o600);
  assert.equal(statSync(env.SELLAT_RECEIPTS_DIR).mode & 0o777, 0o700);
  // A step sent again answers the record already written: still one receipt.
  assert.deepEqual(keepReceipt(TRACE, RECORDS[0], env), { kept: false, why: 'already', path: first.path });
  assert.equal(keepReceipt(TRACE, RECORDS[1], env).kept, true);
  assert.deepEqual(readReceipts(TRACE, env), { records: RECORDS.slice(0, 2), unreadable: 0, path: first.path });
  // The bytes kept are the record's canonical bytes: its hash can be taken from the file.
  assert.equal(readFileSync(first.path, 'utf8'), `${jcs(RECORDS[0])}\n${jcs(RECORDS[1])}\n`);

  const { signature: _signature, ...unsigned } = RECORDS[2];
  assert.deepEqual(keepReceipt(TRACE, unsigned, env), { kept: false, why: 'unsigned' });
  assert.deepEqual(keepReceipt(TRACE, null, env), { kept: false, why: 'unsigned' });
});

test('receipts can be moved or switched off, a trace id is never a path, and a failure is told, not thrown', () => {
  assert.equal(receiptsDir({ SELLAT_RECEIPTS: 'off' }), null);
  assert.deepEqual(keepReceipt(TRACE, RECORDS[0], { SELLAT_RECEIPTS: 'off' }), { kept: false, why: 'off' });
  assert.match(receiptsDir({}), /\.sellat[/\\]receipts$/);
  assert.equal(receiptsPath('../../etc/passwd', { SELLAT_RECEIPTS_DIR: '/tmp/x' }), null);
  assert.deepEqual(readReceipts('not-an-id', { SELLAT_RECEIPTS_DIR: '/tmp/x' }), { records: [], unreadable: 0, path: null });
  // A directory that cannot be made: the step was recorded all the same.
  const file = join(scratch(), 'a-file');
  writeFileSync(file, 'x');
  const failed = keepReceipt(TRACE, RECORDS[0], { SELLAT_RECEIPTS_DIR: join(file, 'under-a-file') });
  assert.equal(failed.kept, false);
  assert.equal(typeof failed.error, 'string');
});

// --- The client: sent again while Sellat cannot sign ------------------------------------

const refusal = () =>
  new Response(JSON.stringify({ error: { code: 'signing_unavailable', message: 'Sellat could not sign this record right now. Nothing was recorded.', step_recorded: false, retry_after_seconds: 5 } }), {
    status: 503,
    headers: { 'content-type': 'application/json', 'retry-after': '5' },
  });

function clientWith(answers) {
  const calls = [];
  const waits = [];
  const told = [];
  const client = createClient({
    token: 'sellat_test',
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return answers[Math.min(calls.length - 1, answers.length - 1)]();
    },
    sleep: async (ms) => waits.push(ms),
    onSigningRetry: (state) => told.push(state),
  });
  return { client, calls, waits, told };
}

const ok = (json) => () => new Response(JSON.stringify(json), { status: 201, headers: { 'content-type': 'application/json' } });

test('a step refused for want of a signature is sent again with the same key, and waits what it was told', async () => {
  const { client, calls, waits, told } = clientWith([refusal, refusal, ok({ record: RECORDS[1] })]);
  const answer = await client.traceStep(TRACE, { actionType: 'decision', actionDetail: { decision_type: 'x' } });
  assert.deepEqual(answer.record, RECORDS[1]);
  assert.equal(calls.length, 3);
  // The caller gave no key: the client made one, and every sending carries it.
  const keys = calls.map((call) => call.options.headers['Idempotency-Key']);
  assert.match(keys[0], /^[0-9a-f-]{36}$/);
  assert.deepEqual(keys, [keys[0], keys[0], keys[0]]);
  assert.deepEqual(waits, [5000, 5000]);
  assert.deepEqual(told, [
    { attempt: 1, attempts: SIGNING_ATTEMPTS, waitSeconds: 5 },
    { attempt: 2, attempts: SIGNING_ATTEMPTS, waitSeconds: 5 },
  ]);

  // The caller's own key is the one used.
  const own = clientWith([refusal, ok({ record: RECORDS[1] })]);
  await own.client.traceStep(TRACE, { actionType: 'decision', actionDetail: {}, idempotencyKey: 'step-7' });
  assert.deepEqual(own.calls.map((call) => call.options.headers['Idempotency-Key']), ['step-7', 'step-7']);
});

test('it gives up after a few tries with the server’s own words, and never sends a second step for another kind of failure', async () => {
  const down = clientWith([refusal]);
  await assert.rejects(
    down.client.traceStep(TRACE, { actionType: 'decision', actionDetail: {} }),
    (error) => error instanceof SellatApiError && error.code === 'signing_unavailable' && /Nothing was recorded/.test(error.message),
  );
  assert.equal(down.calls.length, SIGNING_ATTEMPTS);
  assert.equal(down.waits.length, SIGNING_ATTEMPTS - 1);

  const other = clientWith([() => new Response(JSON.stringify({ error: { code: 'unavailable', message: 'The record could not be written.' } }), { status: 503, headers: { 'content-type': 'application/json' } })]);
  await assert.rejects(other.client.traceStep(TRACE, { actionType: 'decision', actionDetail: {} }), (error) => error.code === 'unavailable');
  assert.equal(other.calls.length, 1);
});

test('opening and closing a trace are sent again too; a wait is never shorter than a second nor longer than fifteen', async () => {
  const opening = clientWith([refusal, ok({ id: TRACE })]);
  assert.equal((await opening.client.openTrace({ name: 'x', agentVersion: '1.0.0' })).id, TRACE);
  assert.equal(opening.calls.length, 2);
  const closing = clientWith([refusal, ok({ id: TRACE, state: 'closed' })]);
  assert.equal((await closing.client.closeTrace(TRACE)).state, 'closed');
  assert.equal(closing.calls.length, 2);

  const asked = (seconds) => () =>
    new Response(JSON.stringify({ error: { code: 'signing_unavailable', message: 'x', retry_after_seconds: seconds } }), { status: 503, headers: { 'content-type': 'application/json' } });
  for (const [seconds, waited] of [[0, 1000], [3600, 15000], ['soon', 5000]]) {
    const one = clientWith([asked(seconds), ok({})]);
    await one.client.closeTrace(TRACE);
    assert.deepEqual(one.waits, [waited], String(seconds));
  }
});

// --- The commands ------------------------------------------------------------------------

/** What the mock answers, and what it saw. */
let api;
let server;
let base;

const rowsOf = (records) => records.map((record, sequence) => ({ sequence, kind: 'step', record, record_sha256: recordHash(record), proof_id: null }));
const viewOf = (records) => ({
  id: TRACE,
  name: 'Signing test',
  state: records.at(-1).action_detail.event === 'session_end' ? 'closed' : 'open',
  records: records.length,
  keeps_originals: false,
  hidden: [],
  head: { sequence: records.length - 1, record_id: records.at(-1).record_id, record_sha256: recordHash(records.at(-1)) },
  record_list: rowsOf(records),
  next_from: null,
});

before(async () => {
  server = createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const url = new URL(request.url, 'http://x');
      api.calls.push({ method: request.method, path: url.pathname, key: request.headers['idempotency-key'] ?? null });
      let answer = { status: 404, json: { error: { code: 'not_found', message: 'nope' } } };
      const writes = request.method === 'POST' && (url.pathname === '/api/v2/traces' || url.pathname.endsWith('/steps') || url.pathname.endsWith('/close'));
      if (writes && api.refusals > 0) {
        api.refusals -= 1;
        answer = { status: 503, json: { error: { code: 'signing_unavailable', message: 'Sellat could not sign this record right now. Nothing was recorded.', step_recorded: false, retry_after_seconds: 1 } } };
      } else if (request.method === 'POST' && url.pathname === '/api/v2/traces') {
        answer = { status: 201, json: { ...viewOf(RECORDS.slice(0, 1)) } };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${TRACE}/steps`) {
        answer = { status: 201, json: { trace: { id: TRACE, keeps_originals: false }, ...rowsOf(RECORDS)[api.step], ...(api.stepRecord ? { record: api.stepRecord } : {}), file: null } };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${TRACE}/close`) {
        answer = { status: 201, json: { ...viewOf(RECORDS), record_list: rowsOf(RECORDS).slice(-1) } };
      } else if (request.method === 'GET' && url.pathname === `/api/v2/traces/${TRACE}`) {
        answer = { status: 200, json: { ...viewOf(api.shown), ...(api.viewId ? { id: api.viewId } : {}) } };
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

let receipts;
beforeEach(() => {
  api = { calls: [], refusals: 0, step: 1, shown: RECORDS, stepRecord: null, viewId: null };
  receipts = join(scratch(), 'receipts');
});

function run(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], {
      env: { ...process.env, SELLAT_API_URL: base, SELLAT_API_TOKEN: 'sellat_test', SELLAT_TRACE_ID: TRACE, SELLAT_RECEIPTS_DIR: receipts, SELLAT_EVIDENCE_DIR: join(receipts, 'evidence'), ...env },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

const STEP = ['trace', 'step', '--type', 'decision', '--detail', 'decision_type=signing_test'];
const file = () => join(receipts, `${TRACE}.jsonl`);

test('start, step and end each keep the signed record they were answered with', async () => {
  const started = await run(['trace', 'start', 'Signing test', '--agent-version', '1.0.0']);
  assert.equal(started.status, 0, started.stderr);
  assert.match(started.stdout, new RegExp(`receipt   kept in ${file().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  assert.deepEqual(readReceipts(TRACE, { SELLAT_RECEIPTS_DIR: receipts }).records, RECORDS.slice(0, 1));

  const stepped = await run(STEP);
  assert.equal(stepped.status, 0, stepped.stderr);
  assert.match(stepped.stdout, /receipt   kept in/);

  const ended = await run(['trace', 'end']);
  assert.equal(ended.status, 0, ended.stdout + ended.stderr);
  assert.deepEqual(readReceipts(TRACE, { SELLAT_RECEIPTS_DIR: receipts }).records, [RECORDS[0], RECORDS[1], RECORDS[6]]);
  // Read back and checked here: signed by the staging key, and the three receipts are those records.
  assert.match(ended.stdout, /signed: 7 record\(s\) carry the signature of «https:\/\/staging\.sellat\.app», each checked against the keys this CLI carries/);
  assert.match(ended.stdout, /is a deployment for trials, not the service/);
  assert.match(ended.stdout, /receipts  3 of 3 kept on this machine are the record at their place/);
});

test('with --json or --id-only the receipt is said on stderr, and stdout stays what a program reads', async () => {
  const stepped = await run([...STEP, '--json']);
  assert.equal(stepped.status, 0, stepped.stderr);
  assert.equal(JSON.parse(stepped.stdout).record.record_id, RECORDS[1].record_id);
  assert.match(stepped.stderr, /receipt   kept in/);
  const started = await run(['trace', 'start', 'Signing test', '--agent-version', '1.0.0', '--id-only']);
  assert.equal(started.stdout.trim(), TRACE);
  assert.match(started.stderr, /receipt   kept in/);
});

test('SELLAT_RECEIPTS=off keeps none and says nothing; "trace receipts" tells where they are', async () => {
  const off = await run(STEP, { SELLAT_RECEIPTS: 'off' });
  assert.equal(off.status, 0);
  assert.doesNotMatch(off.stdout + off.stderr, /receipt/);
  assert.equal(existsSync(file()), false);

  await run(STEP);
  const listed = await run(['trace', 'receipts']);
  assert.equal(listed.status, 0);
  assert.match(listed.stdout, /receipts  1 kept for this trace/);
  assert.ok(listed.stdout.includes(file()));
  assert.deepEqual(JSON.parse((await run(['trace', 'receipts', '--json'])).stdout), { trace_id: TRACE, path: file(), receipts: 1, unreadable_lines: 0 });
});

test('a trace shown without a record this machine holds a receipt for is BROKEN, exit 1', async () => {
  api.step = 5;
  await run(STEP);
  // The server now shows the trace cut after its third record: what was signed at place 5 is gone.
  api.shown = RECORDS.slice(0, 3);
  const shown = await run(['trace', 'show']);
  assert.equal(shown.status, 1, shown.stdout);
  assert.match(shown.stdout, /BROKEN at record 5: receipt/);
  assert.match(shown.stdout, /not the one this machine was handed/);
  // And it is never saved as if it were evidence.
  const out = join(scratch(), 'trace.json');
  const saved = await run(['trace', 'show', '--out', out]);
  assert.equal(saved.status, 1);
  assert.equal(existsSync(out), false);

  // The whole trace, as it was signed: the same receipt agrees.
  api.shown = RECORDS;
  const whole = await run(['trace', 'show']);
  assert.equal(whole.status, 0, whole.stdout);
  assert.match(whole.stdout, /receipts  1 of 1 kept on this machine/);
});

test('trace verify reads a saved file against the receipts of that trace, and its signatures against the keys carried', async () => {
  await run(STEP);
  const saved = join(scratch(), 'trace.jsonl');
  writeFileSync(saved, RECORDS.map(jcs).join('\n') + '\n');
  const whole = await run(['trace', 'verify', saved]);
  assert.equal(whole.status, 0, whole.stdout);
  assert.match(whole.stdout, /signed: 7 record\(s\)/);
  assert.match(whole.stdout, /receipts  1 of 1/);

  const changed = structuredClone(RECORDS);
  changed[6].action_detail.duration_ms += 1;
  writeFileSync(saved, changed.map(jcs).join('\n') + '\n');
  const broken = await run(['trace', 'verify', saved]);
  assert.equal(broken.status, 1);
  assert.match(broken.stdout, /BROKEN at record 6: signature/);
});

test('trace verify <pack> checks the receipts the pack carries, not only those kept here', async () => {
  const packOf = (records, receipts) => {
    const rows = records.map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: null }));
    const traceJson = toExport({ id: TRACE, name: 'Job', state: records.length === RECORDS.length ? 'closed' : 'open' }, rows);
    const file = join(scratch(), 'pack.zip');
    writeFileSync(file, packEvidence({ traceJson, index: { format: 'sellat-trace-evidence/1', trace_id: TRACE, items: [] }, read: () => null, receipts: receipts.map(jcs).join('\n') + '\n' }));
    return file;
  };
  // Nothing kept on this machine: the pack's receipt is what the cut trace is checked against.
  const cut = await run(['trace', 'verify', packOf(RECORDS.slice(0, 3), [RECORDS[5]])]);
  assert.equal(cut.status, 1, cut.stdout);
  assert.match(cut.stdout, /BROKEN at record 5: receipt/);
  const whole = await run(['trace', 'verify', packOf(RECORDS, [RECORDS[5]])]);
  assert.equal(whole.status, 0, whole.stdout);
  assert.match(whole.stdout, /receipts  1 of 1/);
});

test('while Sellat cannot sign, the command waits and sends the same step again; the wait is said on stderr', async () => {
  api.refusals = 1;
  const stepped = await run(STEP);
  assert.equal(stepped.status, 0, stepped.stderr);
  assert.match(stepped.stderr, /waiting   Sellat could not sign right now and wrote nothing: sending it again in 1 s \(2 of 4\)/);
  const sent = api.calls.filter((call) => call.path.endsWith('/steps'));
  assert.equal(sent.length, 2);
  assert.match(sent[0].key, /^[0-9a-f-]{36}$/);
  assert.equal(sent[1].key, sent[0].key);
  assert.match(stepped.stdout, /receipt   kept in/);
});

// --- Independent review, 2026-12-04 -------------------------------------------------

test('one line that cannot be read does not make the other receipts vanish, and the next one starts on its own line', async () => {
  const env = { SELLAT_RECEIPTS_DIR: receipts };
  keepReceipt(TRACE, RECORDS[5], env);
  // A write cut short, as a full disk leaves it: half a record and no end of line.
  writeFileSync(file(), readFileSync(file(), 'utf8') + jcs(RECORDS[6]).slice(0, 80));
  assert.deepEqual(readReceipts(TRACE, env).records, [RECORDS[5]]);
  assert.equal(readReceipts(TRACE, env).unreadable, 1);
  assert.equal(keepReceipt(TRACE, RECORDS[1], env).kept, true);
  assert.deepEqual(readReceipts(TRACE, env).records, [RECORDS[5], RECORDS[1]]);

  // The receipt that is still readable still catches a trace cut short; the lost one is told.
  api.shown = RECORDS.slice(0, 3);
  const shown = await run(['trace', 'show']);
  assert.equal(shown.status, 1, shown.stdout);
  assert.match(shown.stdout, /BROKEN at record 5: receipt/);
  api.shown = RECORDS;
  const whole = await run(['trace', 'show']);
  assert.match(whole.stdout, /warning   1 line\(s\) of .* cannot be read: those receipts are lost/);
  assert.match(whole.stdout, /receipts  2 of 2 kept on this machine/);
  assert.match((await run(['trace', 'receipts'])).stdout, /warning   1 line\(s\) of that file cannot be read/);
});

test('the server does not get to answer with another trace than the one asked for', async () => {
  keepReceipt(TRACE, RECORDS[1], { SELLAT_RECEIPTS_DIR: receipts });
  // Asked for TRACE, it answers a trace that calls itself something else: the receipts kept
  // for TRACE would otherwise never be looked at.
  api.viewId = '99999999-9999-4999-8999-999999999999';
  const shown = await run(['trace', 'show']);
  assert.equal(shown.status, 1, shown.stdout);
  assert.match(shown.stdout, /BROKEN at record 0: other_trace/);
});

test('silence is never «compared, and they agree»: with no receipts held, it says so and for which trace', async () => {
  const shown = await run(['trace', 'show']);
  assert.equal(shown.status, 0, shown.stdout);
  assert.match(shown.stdout, new RegExp(`receipts  none kept on this machine for trace ${TRACE}: nothing to compare it with`));

  // A saved file is compared with the receipts of the trace it says it is — and says which one that is.
  keepReceipt(TRACE, RECORDS[1], { SELLAT_RECEIPTS_DIR: receipts });
  const saved = join(scratch(), 'trace.jsonl');
  writeFileSync(saved, RECORDS.map(jcs).join('\n') + '\n');
  assert.match((await run(['trace', 'verify', saved])).stdout, /receipts  1 of 1 kept on this machine/);
});

test('a record is kept as a receipt only if it is one: of this trace, with a signature that verifies', async () => {
  // The answer carries an edited record with the signature of the real one.
  api.stepRecord = { ...RECORDS[1], action_detail: { decision_type: 'edited' } };
  const edited = await run(STEP);
  assert.equal(edited.status, 0, edited.stderr);
  assert.match(edited.stderr, /does not verify with its recorder's key: no receipt was kept/);
  assert.equal(existsSync(file()), false);
  assert.doesNotMatch(edited.stdout, /receipt   kept/);

  // A genuine record, of some other trace: filed here it would contradict this trace for ever.
  api.stepRecord = RECORDS[1];
  const other = '22222222-2222-4222-8222-222222222222';
  api.stepRecord = { ...RECORDS[1], session_id: other };
  const foreign = await run(STEP);
  assert.match(foreign.stderr, /carries a record of another trace \(22222222-2222-4222-8222-222222222222\): no receipt was kept/);
  assert.equal(existsSync(file()), false);
});

test('a receipt that cannot be checked is not a full answer: trace verify exits 4, as sellat-verify does', async () => {
  const env = { SELLAT_RECEIPTS_DIR: receipts };
  keepReceipt(TRACE, RECORDS[1], env);
  // Someone edited the file of receipts: that line proves nothing either way.
  writeFileSync(file(), readFileSync(file(), 'utf8') + jcs({ ...RECORDS[2], action_detail: { decision_type: 'edited' } }) + '\n');
  const saved = join(scratch(), 'trace.jsonl');
  writeFileSync(saved, RECORDS.map(jcs).join('\n') + '\n');
  const out = await run(['trace', 'verify', saved]);
  assert.equal(out.status, 4, out.stdout);
  assert.match(out.stdout, /receipts  1 of 2 kept on this machine are the record at their place \(1 could not be checked\)/);
});

test('a failed step names its key, so «send it again with the same key» can be done', async () => {
  api.refusals = 10;
  const out = await run(STEP);
  assert.equal(out.status, 1);
  // Four sendings, one key, and the server's own words at the end.
  const sent = api.calls.filter((call) => call.path.endsWith('/steps'));
  assert.equal(sent.length, 4);
  assert.equal(new Set(sent.map((call) => call.key)).size, 1);
  assert.match(out.stderr, /Nothing was recorded/);
});
