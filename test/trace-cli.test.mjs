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

const bin = new URL('../bin/sellat.mjs', import.meta.url).pathname;
const TRACE = '11111111-1111-4111-8111-111111111111';
const sha = (data) => createHash('sha256').update(data).digest('hex');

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
      if (request.method === 'GET' && url.pathname === `/api/v2/traces/${TRACE}`) {
        answer = { status: 200, json: { id: TRACE, name: 'Job', state: 'open', records: 1, keeps_originals: api.keeps, head: {}, record_list: [], next_from: null } };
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
            file: sent.file ? { id: 'file-1', name: sent.file.name, hash: sent.file.hash, ...(api.inCustody ? { original: { size_bytes: 5 } } : {}) } : null,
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
  api = { calls: [], keeps: false, replayed: false, inCustody: false, custodyDown: false };
});

function run(...args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], { env: { ...process.env, SELLAT_API_URL: base, SELLAT_API_TOKEN: 'sellat_test', SELLAT_TRACE_ID: TRACE } });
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

test('trace hide sends the whole set of positions; --none sends none', async () => {
  const some = await run('trace', 'hide', '2', '5');
  assert.equal(some.status, 0, some.stderr);
  assert.deepEqual(JSON.parse(api.calls[0].body.toString('utf8')), { sequences: [2, 5] });
  assert.match(some.stdout, /Hiding is not erasing/);
  const none = await run('trace', 'hide', '--none');
  assert.deepEqual(JSON.parse(api.calls[1].body.toString('utf8')), { sequences: [] });
  assert.match(none.stdout, /the link shows every record/);
  assert.equal((await run('trace', 'hide')).status, 1);
  assert.equal((await run('trace', 'hide', 'two')).status, 1);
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
