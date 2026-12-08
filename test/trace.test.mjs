import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createClient } from '../src/api.mjs';
import { fromJsonl, jcs, readTraceFile, recordHash, sessionHash, toExport, toJsonl, verifyEntries, verifyRecords, verifyRows } from '../src/trace.mjs';

// Built by sellat-app's own code (tests/trace/fixture.test.ts there); this
// verifier is written separately and must reach the same verdict.
const FIXTURE = readFileSync(new URL('./fixtures/closed-trace.jsonl', import.meta.url), 'utf8');
const records = () => fromJsonl(FIXTURE);
const rows = () => records().map((record, sequence) => ({ sequence, record, record_sha256: recordHash(record), proof_id: `00000000-0000-4000-8000-00000000000${sequence}` }));
const bin = new URL('../bin/sellat.mjs', import.meta.url).pathname;
const HASH_A = 'a'.repeat(64);

const withhold = (list, ...indices) =>
  list.map((record, index) => (indices.includes(index) ? { withheld: { sequence_number: index, record_sha256: recordHash(record) } } : { record }));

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
    anchorIndex: 4,
    linkedFrom: 0,
    headSha256: recordHash(records()[4]),
    // Built before Sellat signed its records: `trace-signatures.test.mjs` has the signed ones.
    signatures: { state: 'none', signed: 0, kids: [] },
  });
});

test('each record names the hash of the one before it, and carries its own nonce', () => {
  const list = records();
  for (let n = 1; n < list.length; n += 1) {
    assert.equal(list[n].prev_hash, createHash('sha256').update(jcs(list[n - 1])).digest('hex'));
  }
  assert.equal(list[4].action_detail.session_hash, sessionHash(list.slice(0, 4).map(recordHash)));
  assert.equal(new Set(list.map((record) => record.nonce)).size, 5);
});

test('a changed, removed or swapped record breaks the chain', () => {
  const changed = records();
  changed[2] = { ...changed[2], outcome: 'failure' };
  assert.deepEqual(verifyRecords(changed).firstBroken, { index: 3, problem: 'link' });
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
  list[4] = { ...list[4], action_detail: { ...list[4].action_detail, session_hash: HASH_A } };
  assert.deepEqual(verifyRecords(list).firstBroken, { index: 4, problem: 'close' });
});

test('a withheld record in a closed trace is bound like any other', () => {
  const verdict = verifyEntries(withhold(records(), 2));
  assert.equal(verdict.integrity, 'intact');
  assert.equal(verdict.completeness, 'closed');
  assert.equal(verdict.withheld, 1);
  assert.equal(verdict.linkedFrom, 0);
  const swapped = withhold(records(), 2);
  swapped[2] = { withheld: { sequence_number: 2, record_sha256: HASH_A } };
  assert.deepEqual(verifyEntries(swapped).firstBroken, { index: 3, problem: 'link' });
});

test('a withheld record in an open trace is bound only forwards: the date does not reach before it', () => {
  const open = records().slice(0, 4);
  const verdict = verifyEntries(withhold(open, 2));
  assert.equal(verdict.completeness, 'open');
  assert.equal(verdict.anchorIndex, 3);
  assert.equal(verdict.linkedFrom, 2);
});

test('forged records before a withheld entry carrying an old hash are never covered by its date', () => {
  // Three records made up today, then «withheld» with a hash anchored long ago.
  const forged = records().slice(0, 3);
  const entries = [...forged.map((record) => ({ record })), { withheld: { sequence_number: 3, record_sha256: HASH_A } }];
  const verdict = verifyEntries(entries);
  assert.equal(verdict.completeness, 'open');
  // The date is read from the last visible record, not from the withheld tail.
  assert.equal(verdict.anchorIndex, 2);
  assert.equal(verdict.headSha256, recordHash(forged[2]));
  assert.notEqual(verdict.headSha256, HASH_A);
});

test('an entry is a record or a withheld hash, never both, never neither', () => {
  const list = records();
  const both = list.map((record) => ({ record }));
  both[2] = { record: { ...list[2], outcome: 'failure' }, withheld: { sequence_number: 2, record_sha256: recordHash(list[2]) } };
  assert.deepEqual(verifyEntries(both).firstBroken, { index: 2, problem: 'shape' });
  for (const bad of [null, 7, 'x', [], {}, { withheld: null }, { record: null }]) {
    assert.deepEqual(verifyEntries([{ record: list[0] }, bad]).firstBroken, { index: 1, problem: 'shape' });
  }
  assert.equal(verifyEntries(null).integrity, 'broken');
});

test('a record whose stored hash the server misstates is caught', () => {
  const list = rows();
  assert.equal(verifyRows(list).integrity, 'intact');
  list[1].record_sha256 = 'b'.repeat(64);
  assert.deepEqual(verifyRows(list).firstBroken, { index: 1, problem: 'stored_hash' });
  assert.equal(verifyRows([{ record: null, record_sha256: HASH_A }]).firstBroken.problem, 'stored_hash');
});

test('the saved trace.json keeps every proof id and reads back to the same chain', () => {
  const file = toExport({ id: 'tr', name: 'Job', state: 'closed' }, rows());
  const read = readTraceFile(file);
  assert.deepEqual(read.entries, records().map((record) => ({ record })));
  assert.equal(read.proofIds[4], '00000000-0000-4000-8000-000000000004');
  assert.equal(verifyEntries(read.entries).completeness, 'closed');
  // Also with a byte-order mark, and as the server writes it (entries one per line).
  assert.equal(readTraceFile(`﻿${file}`).entries.length, 5);
});

test('the jsonl export reads back to the same records, without proof ids', () => {
  assert.equal(toJsonl(rows()), FIXTURE);
  const read = readTraceFile(FIXTURE);
  assert.deepEqual(read.entries, records().map((record) => ({ record })));
  assert.deepEqual(read.proofIds, [null, null, null, null, null]);
});

test('a file in another format is refused, not guessed at', () => {
  assert.throws(() => readTraceFile('{"format":"something-else","entries":[]}'), /sellat-trace-export/);
});

test('the client opens, steps with only the hash of a file, closes and reads by page', async () => {
  const calls = [];
  const client = createClient({
    token: 't',
    baseUrl: 'https://api.example',
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      const page = new URL(url).searchParams.get('from');
      const body = url.includes('/traces/tr?') || url.endsWith('/traces/tr')
        ? { id: 'tr', record_list: [{ sequence: Number(page ?? 0) }], next_from: page === '1' ? null : 1 }
        : { id: 'tr' };
      return new Response(JSON.stringify(body), { status: 200 });
    },
  });
  await client.openTrace({ name: 'Job', agentVersion: '1.0.0', agentId: 'urn:agent:x', keepOriginals: true });
  await client.traceStep('tr', { actionType: 'decision', actionDetail: { decision_type: 'approve' }, file: { hash: 'f'.repeat(64), name: 'report.pdf' }, idempotencyKey: 'step-1' });
  await client.closeTrace('tr');
  await client.closeTrace('tr', { qualified: true });
  const { rows: read } = await client.traceWithRecords('tr');

  assert.deepEqual(JSON.parse(calls[0].options.body), { name: 'Job', agent_version: '1.0.0', keep_originals: true, agent_id: 'urn:agent:x' });
  assert.equal(calls[1].url, 'https://api.example/api/v2/traces/tr/steps');
  assert.equal(calls[1].options.headers['Idempotency-Key'], 'step-1');
  assert.deepEqual(JSON.parse(calls[1].options.body), { action_type: 'decision', action_detail: { decision_type: 'approve' }, file: { hash: 'f'.repeat(64), name: 'report.pdf' } });
  assert.equal(calls[2].options.body, undefined);
  assert.deepEqual(JSON.parse(calls[3].options.body), { qualified: true });
  assert.equal(calls[4].url, 'https://api.example/api/v2/traces/tr?limit=500');
  assert.equal(calls[5].url, 'https://api.example/api/v2/traces/tr?from=1&limit=500');
  assert.deepEqual(read.map((row) => row.sequence), [0, 1]);
});

test('trace verify needs no account, and its exit code says intact (4 here: an unsigned chain of an unknown recorder), open (4) or broken (1)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sellat-trace-'));
  const env = { ...process.env };
  delete env.SELLAT_API_TOKEN;
  const run = (name, content) => {
    const file = join(dir, name);
    writeFileSync(file, content);
    return spawnSync(process.execPath, [bin, 'trace', 'verify', file], { env, encoding: 'utf8' });
  };
  // The fixture is an unsigned chain whose recorder is not Sellat. Since Sellat signs its records
  // (2026-12-08), that is intact but not a full answer: anyone can write one. A signed trace of a
  // recorder this CLI carries is 0 (`trace-receipts.test.mjs`).
  const closed = run('closed.jsonl', FIXTURE);
  assert.equal(closed.status, 4);
  assert.match(closed.stdout, /chain intact · closed \(5 records\)/);
  assert.match(closed.stdout, /not signed, and its recorder \(«https:\/\/sellat\.test»\) is not one this CLI knows/);
  assert.equal(run('open.jsonl', records().slice(0, 3).map(jcs).join('\n') + '\n').status, 4);
  const broken = run('broken.jsonl', FIXTURE.replace('"outcome":"success"', '"outcome":"failure"'));
  assert.equal(broken.status, 1);
  assert.match(broken.stdout, /BROKEN at record/);
  const exported = run('trace.json', toExport({ id: 'tr', name: 'Job', state: 'closed' }, rows()));
  assert.equal(exported.status, 4);
});

test('--help prints the trace commands', () => {
  const out = spawnSync(process.execPath, [bin, 'trace', '--help'], { encoding: 'utf8' }).stdout;
  assert.match(out, /sellat trace start/);
  assert.match(out, /sellat trace verify/);
});

test('src/trace.mjs is the same file in sellat-cli and sellat-verify', async () => {
  // One verifier, two homes: change it in both, then update this hash in both.
  const { createHash } = await import('node:crypto');
  const { readFileSync } = await import('node:fs');
  const source = readFileSync(new URL('../src/trace.mjs', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'), 'b2db86ca0f214106ce85be6e61a0f1ed22f094086cd7ce862949092d3145bab6');
});

