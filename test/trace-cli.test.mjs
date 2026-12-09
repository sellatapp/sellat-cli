/**
 * The `sellat trace` commands against a mock API: what is sent, what is
 * uploaded and when, and what the exit code says. The file's bytes must never
 * travel unless custody was asked for — on the command, or by the trace's own
 * setting, which the command says before uploading.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { readFileSync } from 'node:fs';
import { fromJsonl, recordHash, verifyEntries } from '../src/trace.mjs';

const bin = new URL('../bin/sellat.mjs', import.meta.url).pathname;
const TRACE = '11111111-1111-4111-8111-111111111111';
const sha = (data) => createHash('sha256').update(data).digest('hex');
/** Evidence is kept in a folder of the test's own, never in the home directory. */
const EVIDENCE_ROOT = mkdtempSync(join(tmpdir(), 'sellat-cli-evidence-'));

/** What the mock answers, and what it saw. */
let api;
let server;
let base;

before(async () => {
  server = createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks);
      const url = new URL(request.url, 'http://x');
      api.calls.push({ method: request.method, path: url.pathname + url.search, body });
      let answer = { status: 404, json: { error: { code: 'not_found', message: 'nope' } } };
      // A test may serve a whole trace of its own: it is then asked for by that trace's id.
      if (request.method === 'GET' && url.pathname === `/api/v2/traces/${api.view?.id ?? TRACE}`) {
        answer = {
          status: 200,
          json: api.view ?? { id: TRACE, name: 'Job', state: 'open', records: 1, keeps_originals: api.keeps, hidden: api.hidden, head: {}, record_list: [], next_from: null },
        };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${TRACE}/steps` && api.allowanceUsedUp) {
        answer = {
          status: 402,
          json: { error: { code: 'payment_required', message: 'The free allowance of Sellat Trace is used up: 500 steps per account, once.', reason: 'free_steps_used_up', free_steps: { limit: 500, used: 500, remaining: 0 }, step_recorded: false } },
        };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${TRACE}/close`) {
        answer = { status: 402, json: { error: { code: 'payment_required', message: 'The trace is closed, but no qualified seal was left to put on it.', seals_remaining: 0, trace_state: 'closed' } } };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${TRACE}/steps`) {
        const sent = JSON.parse(body.toString('utf8'));
        answer = {
          status: api.replayed ? 200 : 201,
          json: {
            trace: { id: TRACE, keeps_originals: api.keeps },
            sequence: 3,
            kind: 'step',
            record: { action_type: sent.action_type, outcome: 'success', prev_hash: 'a'.repeat(64) },
            record_sha256: 'b'.repeat(64),
            proof_id: 'p3',
            file: sent.file
              ? {
                  id: 'file-1',
                  name: sent.file.name,
                  hash: sent.file.hash,
                  ...(api.inCustody ? { original: { size_bytes: 5 } } : {}),
                  ...(api.sealLost ? { qualified: { state: 'not_issued', code: 'payment_required', message: 'No seal left.' } } : {}),
                }
              : null,
            ...(api.replayed ? { replayed: true } : {}),
          },
        };
      } else if (request.method === 'PUT' && url.pathname === '/api/v2/proofs/file-1/original') {
        answer = api.custodyDown
          ? { status: 503, json: { error: { code: 'custody_unavailable', message: 'Custody is not available.' } } }
          : { status: 201, json: { id: 'file-1', original: { size_bytes: body.length } } };
      } else if (request.method === 'POST' && url.pathname === `/api/v2/traces/${TRACE}/hidden`) {
        answer = { status: 200, json: { id: TRACE, hidden: JSON.parse(body.toString('utf8')).sequences } };
      } else if (request.method === 'GET' && url.pathname === '/api/v2/groups') {
        answer = { status: 200, json: { data: [{ id: '22222222-2222-4222-8222-222222222222', name: 'Job', proofs: 2, trace: { id: TRACE, state: 'closed' } }], next_cursor: null } };
      } else if (request.method === 'POST' && url.pathname.endsWith('/link')) {
        answer = { status: 200, json: { enabled: true, url: 'https://sellat.app/en/e/token' } };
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
  api = { calls: [], keeps: false, replayed: false, inCustody: false, custodyDown: false, hidden: [], view: null, sealLost: false, allowanceUsedUp: false };
});

function run(...args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], { env: { ...process.env, SELLAT_API_URL: base, SELLAT_API_TOKEN: 'sellat_test', SELLAT_TRACE_ID: TRACE, SELLAT_EVIDENCE_DIR: EVIDENCE_ROOT } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function scratchFile(content = 'hello') {
  const file = join(mkdtempSync(join(tmpdir(), 'sellat-cli-trace-')), 'report.txt');
  writeFileSync(file, content);
  return file;
}

const STEP = ['trace', 'step', '--type', 'decision', '--detail', 'decision_type=generate'];
const uploads = () => api.calls.filter((call) => call.method === 'PUT');
const stepBody = () => JSON.parse(api.calls.find((call) => call.path.endsWith('/steps')).body.toString('utf8'));

test('a step with a file sends its hash, name, size and type — never its bytes', async () => {
  const file = scratchFile('secret contents');
  const out = await run(...STEP, '--file', file);
  assert.equal(out.status, 0, out.stderr);
  assert.equal(uploads().length, 0);
  assert.deepEqual(stepBody().file, { hash: sha('secret contents'), name: 'report.txt', size: 15, mime_type: 'text/plain' });
  assert.ok(!api.calls.some((call) => call.body.includes('secret contents')));
  assert.match(out.stdout, /stays on this machine/);
});

test('--store uploads the very bytes that were hashed', async () => {
  const file = scratchFile('keep me');
  const out = await run(...STEP, '--file', file, '--store');
  assert.equal(out.status, 0, out.stderr);
  assert.equal(uploads().length, 1);
  assert.equal(sha(uploads()[0].body), stepBody().file.hash);
  assert.match(out.stdout, /original  in custody/);
});

test('a trace opened with --store keeps every step\'s original, and says so before uploading', async () => {
  api.keeps = true;
  const out = await run(...STEP, '--file', scratchFile('kept by the trace'));
  assert.equal(out.status, 0, out.stderr);
  assert.equal(uploads().length, 1);
  assert.match(out.stdout, /this trace keeps originals, set when it was opened/);
});

test('--no-store keeps the file here even on a trace that keeps originals', async () => {
  api.keeps = true;
  const out = await run(...STEP, '--file', scratchFile(), '--no-store');
  assert.equal(out.status, 0, out.stderr);
  assert.equal(uploads().length, 0);
  // The trace was not even asked: the command had already decided.
  assert.ok(!api.calls.some((call) => call.method === 'GET'));
});

test('a retry completes the custody the first try lost', async () => {
  api.replayed = true;
  const out = await run(...STEP, '--file', scratchFile('retry'), '--store', '--idempotency-key', 'step-3');
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /already recorded/);
  assert.equal(uploads().length, 1);
});

test('a retry does not upload again what is already in custody', async () => {
  api.replayed = true;
  api.inCustody = true;
  const out = await run(...STEP, '--file', scratchFile('retry'), '--store', '--idempotency-key', 'step-3');
  assert.equal(out.status, 0, out.stderr);
  assert.equal(uploads().length, 0);
  assert.match(out.stdout, /original  in custody/);
});

test('a step recorded whose original could not be kept exits 3 and says how to finish', async () => {
  api.custodyDown = true;
  const out = await run(...STEP, '--file', scratchFile(), '--store');
  assert.equal(out.status, 3);
  assert.match(out.stderr, /the step is recorded, but the original was not kept/);
  assert.match(out.stdout, /record    #3/);
});

test('flags that cannot mean anything are refused before anything is sent', async () => {
  for (const args of [
    [...STEP, '--store'],
    [...STEP, '--qualified'],
    [...STEP, '--file', scratchFile(), '--hash', 'a'.repeat(64)],
    [...STEP, '--file', scratchFile(), '--store', '--no-store'],
  ]) {
    const out = await run(...args);
    assert.equal(out.status, 1, args.join(' '));
  }
  assert.equal(api.calls.length, 0);
});

const hideBodies = () => api.calls.filter((call) => call.method === 'POST' && call.path.endsWith('/hidden')).map((call) => JSON.parse(call.body.toString('utf8')));

test('trace hide sends the whole set of positions; --none sends none', async () => {
  const some = await run('trace', 'hide', '2', '5');
  assert.equal(some.status, 0, some.stderr);
  assert.deepEqual(hideBodies()[0], { sequences: [2, 5] });
  assert.match(some.stdout, /Hiding is not erasing/);
  const none = await run('trace', 'hide', '--none');
  assert.deepEqual(hideBodies()[1], { sequences: [] });
  assert.match(none.stdout, /the link shows every record/);
  for (const bad of [[], ['two'], [''], [' '], ['0x10'], ['1e1']]) {
    assert.equal((await run('trace', 'hide', ...bad)).status, 1, JSON.stringify(bad));
  }
  assert.equal(hideBodies().length, 2);
});

test('trace hide says which steps show again, since the list replaces the previous one', async () => {
  api.hidden = [2, 5];
  const out = await run('trace', 'hide', '7');
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /records 2, 5 show again in full on the link/);
});

test('linking a trace says that every record becomes visible, not only names', async () => {
  const out = await run('link', 'Job');
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /This is a trace\. Anyone with this link sees every record/);
  assert.match(out.stdout, /sellat trace hide/);
});

test('the token is never printed', async () => {
  const out = await run(...STEP, '--file', scratchFile(), '--store', '--json');
  assert.ok(!out.stdout.includes('sellat_test') && !out.stderr.includes('sellat_test'));
});

// --- Second independent review (2026-12-02) -------------------------------------

test('with --json the custody notice still comes, on stderr, before the step is sent', async () => {
  api.keeps = true;
  const out = await run(...STEP, '--file', scratchFile('json'), '--json');
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stderr, /the original will be uploaded/);
  assert.doesNotThrow(() => JSON.parse(out.stdout));
});

test('a step whose file seal was not issued exits 3 and says how to add it', async () => {
  api.sealLost = true;
  const out = await run(...STEP, '--hash', 'a'.repeat(64), '--qualified');
  assert.equal(out.status, 3);
  assert.match(out.stderr, /qualified seal was not issued \(payment_required\)/);
  assert.match(out.stderr, /sellat seal file-1/);
});

test('trace verify: a file that is not there is a usage error (2), a file that is not a trace fails (1)', async () => {
  assert.equal((await run('trace', 'verify', '/nowhere/trace.json')).status, 2);
  assert.equal((await run('trace', 'verify', scratchFile('not json'))).status, 1);
});

test('trace show --out writes the steps hidden on the link as the link does; --with-hidden keeps them', async () => {
  const records = fromJsonl(readFileSync(new URL('./fixtures/closed-trace.jsonl', import.meta.url), 'utf8'));
  const rows = records.map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: `p${sequence}` }));
  // A trace's id is the session its records name: the CLI refuses an answer where they differ.
  const fixtureId = records[0].session_id;
  api.view = {
    id: fixtureId,
    name: 'Job',
    state: 'closed',
    records: rows.length,
    hidden: [2],
    head: { sequence: 4, record_sha256: rows[4].record_sha256 },
    record_list: rows,
    next_from: null,
  };
  const dir = mkdtempSync(join(tmpdir(), 'sellat-cli-show-'));
  const shared = join(dir, 'trace.json');
  const out = await run('trace', 'show', fixtureId, '--out', shared);
  assert.equal(out.status, 0, out.stderr);
  const saved = JSON.parse(readFileSync(shared, 'utf8'));
  assert.deepEqual(saved.entries[2], { withheld: { sequence_number: 2, record_sha256: rows[2].record_sha256 } });
  assert.ok(!readFileSync(shared, 'utf8').includes(records[2].nonce));
  assert.equal(verifyEntries(saved.entries).integrity, 'intact');
  assert.match(out.stdout, /steps 2 written as on the link/);

  const full = join(dir, 'full.json');
  const mine = await run('trace', 'show', fixtureId, '--out', full, '--with-hidden');
  assert.equal(mine.status, 0, mine.stderr);
  assert.ok('record' in JSON.parse(readFileSync(full, 'utf8')).entries[2]);
  assert.match(mine.stdout, /keep this file to yourself/);

  const lines = await run('trace', 'show', fixtureId, '--out', join(dir, 'trace.jsonl'));
  assert.equal(lines.status, 2);
  assert.match(lines.stderr, /a \.jsonl cannot hide them/);
});

test('text from the server cannot steer the terminal', async () => {
  api.view = { id: TRACE, name: 'Job\u001b[2K\rchecked   chain intact', state: 'open', records: 0, hidden: [], head: {}, record_list: [], next_from: null };
  const out = await run('trace', 'show');
  assert.ok(!out.stdout.includes('\u001b'), out.stdout);
  assert.ok(!out.stdout.includes('\r'), out.stdout);
});

test('an API that cannot be reached is one line, not a stack trace', async () => {
  const child = spawn(process.execPath, [bin, ...STEP], { env: { ...process.env, SELLAT_API_URL: 'http://127.0.0.1:9', SELLAT_API_TOKEN: 'sellat_test', SELLAT_TRACE_ID: TRACE, SELLAT_EVIDENCE_DIR: EVIDENCE_ROOT } });
  let stderr = '';
  child.stderr.on('data', (chunk) => (stderr += chunk));
  const status = await new Promise((resolve) => child.on('close', resolve));
  assert.equal(status, 1);
  assert.match(stderr, /could not reach the Sellat API/);
  assert.doesNotMatch(stderr, /at .*\.mjs:\d+/);
});

// --- Third independent review (2026-12-03) --------------------------------------

test('a used-up free allowance is said as such, never as «no seals left»', async () => {
  api.allowanceUsedUp = true;
  const out = await run(...STEP);
  assert.equal(out.status, 1);
  assert.match(out.stderr, /free allowance of Sellat Trace is used up/);
  assert.doesNotMatch(out.stderr, /seals remaining|precios/);
});

test('trace end --qualified that closed without its seal exits 3, not the 1 of «not closed»', async () => {
  const out = await run('trace', 'end', '--qualified');
  assert.equal(out.status, 3);
  assert.match(out.stderr, /the trace is closed, but its qualified seal was not issued/);
});

test('a wrong option is a usage error (2), one line, no stack trace', async () => {
  const out = await run('trace', 'verify', 'x.json', '--offline');
  assert.equal(out.status, 2);
  assert.match(out.stderr, /error: .*--offline/);
  assert.doesNotMatch(out.stderr, /at .*\.mjs:\d+/);
  assert.equal((await run('trace', 'verify', 'a.json', 'b.json')).status, 2);
});

test('trace show --out saves nothing when the server does not say which steps its link hides', async () => {
  api.view = { id: TRACE, name: 'Job', state: 'open', records: 0, head: {}, record_list: [], next_from: null };
  const dir = mkdtempSync(join(tmpdir(), 'sellat-cli-hidden-'));
  const out = await run('trace', 'show', '--out', join(dir, 'trace.json'));
  assert.equal(out.status, 1);
  assert.match(out.stderr, /did not say which steps its link hides/);
  api.view = { ...api.view, hidden: ['2'] };
  assert.equal((await run('trace', 'show', '--out', join(dir, 'trace.json'))).status, 1);
});

test('a step on a file that does not exist is one line, a usage error', async () => {
  const out = await run(...STEP, '--file', '/nowhere/report.pdf');
  assert.equal(out.status, 2);
  assert.match(out.stderr, /cannot read \/nowhere\/report.pdf/);
});

