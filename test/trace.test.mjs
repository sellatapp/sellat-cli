import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createClient } from '../src/api.mjs';
import { fromJsonl, jcs, readTraceFile, recordHash, sessionHash, toJsonl, verifyEntries, verifyRecords, verifyTraceView } from '../src/trace.mjs';

// Built by sellat-app's own code (tests/trace/fixture.test.ts there); this
// verifier is written separately and must reach the same verdict.
const FIXTURE = readFileSync(new URL('./fixtures/closed-trace.jsonl', import.meta.url), 'utf8');
const records = () => fromJsonl(FIXTURE);

test('jcs is RFC 8785: the RFC number/string sample', () => {
  const input = JSON.parse(
    '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],' +
      '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}'
  );
  assert.equal(
    jcs(input),
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
  );
});

test('jcs sorts number-like names as text, which JSON.stringify alone does not', () => {
  assert.equal(jcs({ 9: 'nine', 10: 'ten', ' ': 'space' }), '{" ":"space","10":"ten","9":"nine"}');
  assert.throws(() => jcs({ text: 'bad \ud800' }), /valid Unicode/);
});

test('the fixture is byte for byte what jcs writes', () => {
  assert.equal(records().map(jcs).join('\n') + '\n', FIXTURE);
});

test('the fixture built by sellat-app verifies here as intact and closed', () => {
  assert.deepEqual(verifyRecords(records()), {
    integrity: 'intact',
    firstBroken: null,
    completeness: 'closed',
    records: 5,
    withheld: 0,
    headSha256: recordHash(records()[4]),
  });
});

test('each record names the hash of the one before it', () => {
  const list = records();
  for (let n = 1; n < list.length; n += 1) {
    const expected = createHash('sha256').update(jcs(list[n - 1])).digest('hex');
    assert.equal(list[n].prev_hash, expected);
  }
  const close = list[4];
  assert.equal(close.action_detail.session_hash, sessionHash(list.slice(0, 4).map(recordHash)));
});

test('a changed record breaks the chain at the next one', () => {
  const list = records();
  list[2] = { ...list[2], outcome: 'failure' };
  assert.deepEqual(verifyRecords(list).firstBroken, { index: 3, problem: 'link' });
});

test('a removed or swapped record is caught', () => {
  const removed = records();
  removed.splice(2, 1);
  assert.equal(verifyRecords(removed).firstBroken.problem, 'link');
  const swapped = records();
  [swapped[1], swapped[2]] = [swapped[2], swapped[1]];
  assert.equal(verifyRecords(swapped).firstBroken.problem, 'link');
});

test('a cut tail still chains, so it is reported open — never complete', () => {
  const verdict = verifyRecords(records().slice(0, 3));
  assert.equal(verdict.integrity, 'intact');
  assert.equal(verdict.completeness, 'open');
});

test('a forged close record is caught', () => {
  const list = records();
  list[4] = { ...list[4], action_detail: { ...list[4].action_detail, session_hash: 'a'.repeat(64) } };
  assert.deepEqual(verifyRecords(list).firstBroken, { index: 4, problem: 'close' });
});

test('a record whose stored hash the server misstates is caught', () => {
  const view = { record_list: records().map((record) => ({ record, record_sha256: recordHash(record) })) };
  assert.equal(verifyTraceView(view).integrity, 'intact');
  view.record_list[1].record_sha256 = 'b'.repeat(64);
  assert.deepEqual(verifyTraceView(view).firstBroken, { index: 1, problem: 'stored_hash' });
});

test('the jsonl export reads back to the same records', () => {
  const view = { record_list: records().map((record) => ({ record })) };
  assert.equal(toJsonl(view), FIXTURE);
  assert.deepEqual(fromJsonl(toJsonl(view)), records());
});

test('the client opens, steps with only the hash of a file, and closes', async () => {
  const calls = [];
  const client = createClient({
    token: 't',
    baseUrl: 'https://api.example',
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return new Response(JSON.stringify({ id: 'tr', record_list: [] }), { status: 201 });
    },
  });
  await client.openTrace({ name: 'Job', agentVersion: '1.0.0', agentId: 'urn:agent:x' });
  await client.traceStep('tr', {
    actionType: 'decision',
    actionDetail: { decision_type: 'approve' },
    file: { hash: 'f'.repeat(64), name: 'report.pdf' },
    idempotencyKey: 'step-1',
  });
  await client.closeTrace('tr');
  await client.closeTrace('tr', { qualified: true });

  assert.equal(calls[0].url, 'https://api.example/api/v2/traces');
  assert.deepEqual(JSON.parse(calls[0].options.body), { name: 'Job', agent_version: '1.0.0', agent_id: 'urn:agent:x' });
  assert.equal(calls[1].url, 'https://api.example/api/v2/traces/tr/steps');
  assert.equal(calls[1].options.headers['Idempotency-Key'], 'step-1');
  assert.deepEqual(JSON.parse(calls[1].options.body), {
    action_type: 'decision',
    action_detail: { decision_type: 'approve' },
    file: { hash: 'f'.repeat(64), name: 'report.pdf' },
  });
  assert.equal(calls[1].options.headers['Content-Type'], 'application/json');
  assert.equal(calls[2].url, 'https://api.example/api/v2/traces/tr/close');
  assert.equal(calls[2].options.method, 'POST');
  assert.equal(calls[2].options.body, undefined);
  assert.deepEqual(JSON.parse(calls[3].options.body), { qualified: true });
});

test('a link\'s trace.json with a hidden record still verifies, and the hidden record cannot be swapped', () => {
  const list = records();
  const entries = list.map((record, index) =>
    index === 2 ? { withheld: { sequence_number: 2, record_sha256: recordHash(record) }, proof_id: 'p2' } : { record, proof_id: `p${index}` }
  );
  const file = JSON.stringify({ format: 'sellat-trace-export/1', record_format: 'draft-sharif-agent-audit-trail-09', entries }, null, 2);
  const read = readTraceFile(file);
  const verdict = verifyEntries(read);
  assert.equal(verdict.integrity, 'intact');
  assert.equal(verdict.completeness, 'closed');
  assert.equal(verdict.withheld, 1);

  read[2] = { withheld: { sequence_number: 2, record_sha256: 'a'.repeat(64) } };
  assert.deepEqual(verifyEntries(read).firstBroken, { index: 3, problem: 'link' });
});

test('readTraceFile reads the .jsonl export as records', () => {
  assert.deepEqual(readTraceFile(FIXTURE), records().map((record) => ({ record })));
});

test('trace verify needs no account: it runs with no token at all', async () => {
  const { execFileSync } = await import('node:child_process');
  const { mkdtempSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'sellat-trace-'));
  const file = join(dir, 'trace.jsonl');
  writeFileSync(file, FIXTURE);
  const env = { ...process.env };
  delete env.SELLAT_API_TOKEN;
  const out = execFileSync(process.execPath, [new URL('../bin/sellat.mjs', import.meta.url).pathname, 'trace', 'verify', file], { env, encoding: 'utf8' });
  assert.match(out, /chain intact · closed \(5 records\)/);
});

test('openTrace asks to keep originals only when told to', async () => {
  const bodies = [];
  const client = createClient({
    token: 't',
    fetchImpl: async (url, options) => {
      bodies.push(JSON.parse(options.body));
      return new Response(JSON.stringify({ id: 'tr' }), { status: 201 });
    },
  });
  await client.openTrace({ name: 'A', agentVersion: '1.0.0', keepOriginals: true });
  await client.openTrace({ name: 'B', agentVersion: '1.0.0' });
  assert.equal(bodies[0].keep_originals, true);
  assert.equal('keep_originals' in bodies[1], false);
});
