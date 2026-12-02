#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { parseArgs } from 'node:util';
import { createClient, isAnchored, isFailed, SellatApiError } from '../src/api.mjs';
import { readTraceFile, toExport, toJsonl, verifyEntries, verifyRows } from '../src/trace.mjs';
import { fileSize, mimeTypeFor, nameFromFilename, sha256File } from '../src/hash.mjs';

const HELP = `sellat — proof of existence from your terminal (https://sellat.app)

Usage:
  sellat stamp <file> [--name <name>] [--group <group>] [--note <text>] [--meta key=value]... [--qualified] [--store] [--wait]
  sellat stamp --hash <sha256> [--name <name>] [--group <group>] [--note <text>] [--meta key=value]... [--qualified]
  sellat status <id>                      the proof as it stands now
  sellat watch <id> [--interval <s>]      poll until the batch is anchored
  sellat seal <id>                        add the qualified eIDAS seal
  sellat list [--group <group>] [--limit <n>] [--cursor <c>]
  sellat groups [--limit <n>] [--cursor <c>]   the account's groups, with their links
  sellat link <group> [--off] [--lang <es|en|de|fr>]
                                          one public link for the whole group; --off pauses it
  sellat account                          seals left, custody, today's budget
  sellat download <id> <certificate|evidence|tsr|original> [--out <path>] [--lang <es|en|de|fr>]
  sellat original put <id> <file>         keep the original in custody (sends the bytes)
  sellat original delete <id>             end custody; the proof is untouched

  sellat trace start <name> --agent-version <v> [--agent-id <uri>] [--store] [--id-only]
  sellat trace step [<trace-id>] --type <action_type> [--detail key=value]... [--detail-json <json>]
                    [--file <path> | --hash <sha256>] [--name <name>] [--outcome <o>] [--phase <p>]
                    [--model <id>] [--input-hash <sha256>] [--idempotency-key <k>] [--qualified] [--store]
  sellat trace end [<trace-id>] [--qualified]   the close record; --qualified seals it (one seal, the whole trace)
  sellat trace show [<trace-id>] [--out <trace.json>]   records, checked on this machine; --out saves them with their proof ids
  sellat trace verify <file>              check an exported trace offline (.jsonl, or a link's trace.json)
                                          exit 0 closed and intact · 2 intact but open · 1 broken

The file is hashed locally; only its SHA-256 leaves your machine. The one
exception is "--store" / "original put", which you ask for explicitly.

A group is one job in several steps: stamp each step with the same --group
and its own --name, then "sellat link" gives one URL where a person reads the
steps in order and checks each one, without an account. Nothing is public
until you run "sellat link"; whoever has the URL sees the group's name and
each step's name and note. <group> is the name you used, or the group's id.
--note is one optional line about the file (up to 200 characters); it is
shown with it, is not part of the proof, and stamping the same file again
with another --note replaces it.

A trace is a group whose records are chained: each record carries the
SHA-256 of the one before it, so no step can be changed, removed or reordered
without it showing, and "trace end" writes a close record that commits to all
of them. The records follow the IETF draft «Agent Audit Trail» (-09):
--type is one of tool_call, tool_response, decision, delegation, escalation,
error, with the --detail keys that type requires (decision: decision_type;
tool_call: tool_name, parameters_hash; …). Use --detail-json for numbers and
booleans. <trace-id> defaults to $SELLAT_TRACE_ID.

Some evidence changes right after it is sealed: a log keeps growing, a
document is edited again. A proof only covers the exact bytes that were
hashed, so keep those bytes: "--store" puts the original in Sellat's custody
(on "trace start", for every step), or keep a frozen copy yourself and never
touch it. Without the exact original, a proof of a file shows nothing.

Add --json to any command to get the API's answer as is.

Configuration:
  SELLAT_API_TOKEN   API key (or --token). Create one: https://sellat.app/dashboard#api-keys
  SELLAT_API_URL     API base URL (default: https://sellat.app)
`;

const { values, positionals } = parseArgs({
  options: {
    name: { type: 'string' },
    label: { type: 'string' }, // 0.1.x spelling of --name
    hash: { type: 'string' },
    meta: { type: 'string', multiple: true },
    token: { type: 'string' },
    interval: { type: 'string' },
    limit: { type: 'string' },
    cursor: { type: 'string' },
    out: { type: 'string' },
    lang: { type: 'string' },
    group: { type: 'string' },
    note: { type: 'string' },
    off: { type: 'boolean' },
    qualified: { type: 'boolean' },
    store: { type: 'boolean' },
    wait: { type: 'boolean' },
    help: { type: 'boolean' },
    json: { type: 'boolean' },
    'agent-version': { type: 'string' },
    'agent-id': { type: 'string' },
    'principal-type': { type: 'string' },
    'principal-id': { type: 'string' },
    'authority-ref': { type: 'string' },
    'id-only': { type: 'boolean' },
    type: { type: 'string' },
    detail: { type: 'string', multiple: true },
    'detail-json': { type: 'string' },
    outcome: { type: 'string' },
    phase: { type: 'string' },
    file: { type: 'string' },
    model: { type: 'string' },
    'input-hash': { type: 'string' },
    'idempotency-key': { type: 'string' },
  },
  allowPositionals: true,
});

const [command, ...args] = positionals;

if (values.help || !command) {
  console.log(HELP);
  process.exit(command ? 0 : 2);
}

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(1);
}

function makeClient() {
  try {
    return createClient({
      token: values.token ?? process.env.SELLAT_API_TOKEN,
      baseUrl: process.env.SELLAT_API_URL ?? 'https://sellat.app',
    });
  } catch (error) {
    fail(error.message);
  }
}

function parseMetadata(entries = []) {
  const metadata = {};
  for (const entry of entries) {
    const eq = entry.indexOf('=');
    if (eq < 1) {
      fail(`--meta expects key=value, got "${entry}"`);
    }
    metadata[entry.slice(0, eq)] = entry.slice(eq + 1);
  }
  return metadata;
}

const short = (hash) => (hash ? `${hash.slice(0, 10)}…` : '');

function printProof(proof) {
  if (values.json) {
    console.log(JSON.stringify(proof, null, 2));
    return;
  }
  console.log(`id        ${proof.id}`);
  if (proof.name) console.log(`name      ${proof.name}`);
  if (proof.group) console.log(`group     ${proof.group.name}  (${proof.group.id})`);
  if (proof.note) console.log(`note      ${proof.note}`);
  console.log(`state     ${proof.state}`);
  console.log(`hash      ${proof.hash}`);
  for (const a of proof.anchors ?? []) {
    console.log(`polygon   ${a.network} block ${a.block_number ?? '…'} · ${a.block_timestamp ?? ''}`);
    if (a.explorer_url) console.log(`          ${a.explorer_url}`);
  }
  if (proof.bitcoin) {
    console.log(
      `bitcoin   ${proof.bitcoin.state}${proof.bitcoin.block_height ? ` · block ${proof.bitcoin.block_height}` : ''}`
    );
  }
  if (proof.qualified) {
    const q = proof.qualified;
    console.log(`qualified ${q.state}${q.authority ? ` · ${q.authority} · ${q.time}` : ''}`);
  }
  if (proof.original) {
    console.log(`original  in custody (${proof.original.size_bytes} bytes)`);
  }
  if (proof.urls) {
    if (isAnchored(proof)) console.log(`proof     ${proof.urls.proof_json}`);
    if (proof.urls.certificate) console.log(`cert      ${proof.urls.certificate}`);
  }
  if (proof.limitations?.length) {
    console.log(`limits    ${proof.limitations.join(', ')}`);
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A group given by id or by the name it was filed under. */
async function resolveGroup(client, ref) {
  if (UUID.test(ref)) {
    return client.group(ref, { lang: values.lang });
  }
  const page = await client.groups({ name: ref, limit: 1, lang: values.lang });
  if (!page.data?.length) {
    fail(`no group named "${ref}" on this account. See: sellat groups`);
  }
  return page.data[0];
}

function printGroup(group) {
  const link = group.link ? (group.link.enabled ? group.link.url : 'paused') : 'off';
  console.log(`${group.id}  ${String(group.proofs).padStart(4)} proofs  ${group.name}`);
  console.log(`${' '.repeat(38)}link: ${link}`);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function watch(client, id) {
  const intervalMs = Math.max(5, Number(values.interval ?? 30)) * 1000;
  for (;;) {
    const proof = await client.get(id);
    if (isAnchored(proof) || isFailed(proof)) {
      printProof(proof);
      process.exit(isFailed(proof) ? 1 : 0);
    }
    console.log(`state     ${proof.state} — waiting…`);
    await sleep(intervalMs);
  }
}

function save(result, fallbackName) {
  const out = values.out ?? result.fileName ?? fallbackName;
  writeFileSync(out, result.bytes);
  console.log(`saved     ${out} (${result.bytes.length} bytes)`);
}

// --- Traces ----------------------------------------------------------------

function traceIdFrom(ref) {
  const id = ref ?? process.env.SELLAT_TRACE_ID;
  if (!id) fail('this needs a <trace-id>, or SELLAT_TRACE_ID set to one.');
  return id;
}

function stepDetail() {
  let detail = {};
  if (values['detail-json'] !== undefined) {
    try {
      detail = JSON.parse(values['detail-json']);
    } catch {
      fail('--detail-json must be a JSON object.');
    }
    if (typeof detail !== 'object' || detail === null || Array.isArray(detail)) fail('--detail-json must be a JSON object.');
  }
  for (const entry of values.detail ?? []) {
    const eq = entry.indexOf('=');
    if (eq < 1) fail(`--detail expects key=value, got "${entry}"`);
    detail[entry.slice(0, eq)] = entry.slice(eq + 1);
  }
  return detail;
}

function printVerdict(verdict, label) {
  if (verdict.integrity !== 'intact') {
    console.log(`${label} BROKEN at record ${verdict.firstBroken.index}: ${verdict.firstBroken.problem}`);
    return;
  }
  const state =
    verdict.completeness === 'closed'
      ? 'closed'
      : 'open: without a close record nobody can tell whether records are missing at the end';
  console.log(`${label} chain intact · ${state} (${verdict.records} records)`);
  if (verdict.withheld) {
    console.log(`          ${verdict.withheld} record(s) hidden by the owner: their place and hash are in the chain, their content was not checked.`);
    if (verdict.completeness !== 'closed' && verdict.linkedFrom > 0) {
      console.log(`          Open trace: only records ${verdict.linkedFrom}–${verdict.anchorIndex} are chained to its last visible record.`);
    }
  }
}

/** 0 intact and closed · 2 intact but open · 1 broken. */
const verdictCode = (verdict) => (verdict.integrity !== 'intact' ? 1 : verdict.completeness === 'closed' ? 0 : 2);

/**
 * Every record of a trace from the API, checked here: each hashes to what the
 * server stored, the chain holds, and the head the server states is the one
 * the records lead to.
 */
async function fetchAndCheck(client, id) {
  const { view, rows } = await client.traceWithRecords(id);
  let verdict = verifyRows(rows);
  if (verdict.integrity === 'intact' && (rows.length !== view.records || verdict.headSha256 !== view.head?.record_sha256)) {
    verdict = { ...verdict, integrity: 'broken', firstBroken: { index: Math.max(0, rows.length - 1), problem: 'head_mismatch' } };
  }
  return { view, rows, verdict };
}

function printTrace(view) {
  console.log(`trace     ${view.id}`);
  console.log(`name      ${view.name}`);
  console.log(`state     ${view.state} · ${view.records} records`);
  const declared = view.declared_by_agent ?? {};
  console.log(`agent     ${declared.agent_id ?? ''} ${declared.agent_version ?? ''}  (declared by the agent)`);
  console.log(`head      ${short(view.head?.record_sha256)}`);
}

async function traceCommand([action, ...rest]) {
  // `verify` works offline, with no account: the client is made only when a call needs it.
  let made;
  const client = new Proxy({}, { get: (_, key) => (made ??= makeClient())[key] });
  if (action === 'start') {
    const [name] = rest;
    if (!name) fail('trace start needs a <name>: how the trace shows on its link.');
    if (!values['agent-version']) fail('trace start needs --agent-version (a semantic version, e.g. 1.0.0).');
    const principal =
      values['principal-type'] || values['principal-id']
        ? { principal_type: values['principal-type'], principal_id: values['principal-id'], authority_ref: values['authority-ref'] ?? null }
        : undefined;
    const view = await client.openTrace({
      name,
      agentVersion: values['agent-version'],
      agentId: values['agent-id'],
      principal,
      keepOriginals: values.store === true,
    });
    if (values['id-only']) console.log(view.id);
    else if (values.json) console.log(JSON.stringify(view, null, 2));
    else {
      printTrace(view);
      console.log(`\nNext: export SELLAT_TRACE_ID=${view.id}`);
    }
  } else if (action === 'step') {
    const id = traceIdFrom(rest[0]);
    if (!values.type) fail('trace step needs --type: tool_call, tool_response, decision, delegation, escalation or error.');
    let file;
    if (values.file) {
      const hash = await sha256File(values.file);
      file = { hash, name: values.name ?? nameFromFilename(basename(values.file)), size: fileSize(values.file), mime_type: mimeTypeFor(values.file) };
      if (!values.json) console.log(`sha256    ${hash}  (computed locally)`);
    } else if (values.hash) {
      file = { hash: values.hash.toLowerCase(), ...(values.name ? { name: values.name } : {}) };
    }
    if (file && values.qualified) file.qualified = true;
    const result = await client.traceStep(id, {
      actionType: values.type,
      actionDetail: stepDetail(),
      outcome: values.outcome,
      recordPhase: values.phase,
      modelId: values.model,
      inputHash: values['input-hash'],
      file,
      idempotencyKey: values['idempotency-key'],
    });
    // Custody of the original: asked on this step, or for the whole trace when it was opened.
    const keep = values.store === true || result.trace?.keeps_originals === true;
    let stored = null;
    let storeProblem = null;
    if (keep && file && result.file?.id && !result.replayed) {
      if (!values.file) {
        storeProblem = `this trace keeps originals, but --hash sent no file: upload it with "sellat original put ${result.file.id} <file>".`;
      } else {
        try {
          stored = await client.putOriginal(result.file.id, readFileSync(values.file), { contentType: file.mime_type });
        } catch (error) {
          storeProblem = `the step is recorded, but the original was not kept: ${error.message} — retry with "sellat original put ${result.file.id} ${values.file}".`;
        }
      }
    }
    if (values.json) {
      console.log(JSON.stringify({ ...result, original: stored?.original ?? null, original_error: storeProblem }, null, 2));
    } else {
      console.log(`record    #${result.sequence} ${result.record.action_type} · ${result.record.outcome}${result.replayed ? ' (already recorded)' : ''}`);
      console.log(`hash      ${result.record_sha256}`);
      console.log(`after     ${short(result.record.prev_hash)}`);
      if (result.file) console.log(`file      ${result.file.id}  ${result.file.name ?? ''}`);
      if (stored) console.log(`original  in custody (${stored.original?.size_bytes ?? file.size} bytes)`);
      else if (file && !keep) console.log('original  stays on this machine: only its hash was sent. Keep it exactly as it is.');
    }
    if (storeProblem) {
      console.error(`warning: ${storeProblem}`);
      process.exitCode = 3;
    }
  } else if (action === 'end') {
    const id = traceIdFrom(rest[0]);
    const closed = await client.closeTrace(id, { qualified: values.qualified === true });
    // The answer carries only the close record: the chain is read back and checked here.
    const { view, verdict } = await fetchAndCheck(client, id);
    if (values.json) console.log(JSON.stringify({ ...closed, checked_here: verdict }, null, 2));
    else {
      printTrace(view);
      printVerdict(verdict, 'checked  ');
      const seal = closed.close_seal?.qualified;
      if (seal) {
        console.log(`qualified ${seal.state}${seal.authority ? ` · ${seal.authority} · ${seal.time}` : ''}  (on the close record: it covers every record)`);
        if (seal.tsr_url) console.log(`tsr       ${seal.tsr_url}`);
        if (closed.close_seal.urls?.certificate) console.log(`cert      ${closed.close_seal.urls.certificate}`);
      }
    }
    if (verdict.integrity !== 'intact') process.exitCode = 1;
  } else if (action === 'show') {
    const { view, rows, verdict } = await fetchAndCheck(client, traceIdFrom(rest[0]));
    // A chain that does not hold is never written to disk as if it were evidence.
    const writes = values.out && verdict.integrity === 'intact';
    if (writes) {
      writeFileSync(values.out, values.out.endsWith('.jsonl') ? toJsonl(rows) : toExport(view, rows));
    }
    if (values.json) {
      console.log(JSON.stringify({ ...view, record_list: rows, next_from: null, checked_here: verdict }, null, 2));
    } else {
      printTrace(view);
      if (view.keeps_originals) console.log('originals kept in custody: every "trace step --file" uploads its file');
      console.log('');
      for (const row of rows) {
        const r = row.record;
        const what = r.action_type === 'lifecycle' ? r.action_detail.event : `${r.action_type} · ${r.outcome}`;
        console.log(`#${String(row.sequence).padEnd(4)} ${r.timestamp}  ${what}${r.output_hash ? `  file ${short(r.output_hash)}` : ''}`);
      }
      console.log('');
      printVerdict(verdict, 'checked  ');
      console.log('          (every hash recomputed here. This shows the records are consistent, not when they existed:');
      console.log('           for the date, save it with --out trace.json and run: npx sellat-verify trace trace.json --fetch)');
      if (writes) console.log(`saved     ${values.out}`);
      else if (values.out) console.log(`not saved ${values.out}: the chain does not hold.`);
    }
    if (verdict.integrity !== 'intact') process.exitCode = 1;
  } else if (action === 'verify') {
    const [path] = rest;
    if (!path) fail('trace verify needs a file: the trace.json of "sellat trace show --out" or of a shared link, or a .jsonl of records.');
    let entries;
    try {
      ({ entries } = readTraceFile(readFileSync(path, 'utf8')));
    } catch (error) {
      fail(`could not read ${path}: ${error.message}`);
    }
    const verdict = verifyEntries(entries);
    if (values.json) console.log(JSON.stringify(verdict, null, 2));
    else {
      printVerdict(verdict, 'checked  ');
      console.log('          (the chain only. For the date: npx sellat-verify trace <trace.json> --fetch)');
    }
    process.exit(verdictCode(verdict));
  } else {
    fail('trace needs: start | step | end | show | verify. See: sellat --help');
  }
}

try {
  if (command === 'stamp') {
    const client = makeClient();
    const [target] = args;
    let hash = values.hash?.toLowerCase();
    let name = values.name ?? values.label;
    let size;
    let mimeType;

    if (!hash) {
      if (!target) {
        fail('stamp needs a <file> or --hash <sha256>. See: sellat --help');
      }
      hash = await sha256File(target);
      name ??= nameFromFilename(basename(target));
      size = fileSize(target);
      mimeType = mimeTypeFor(target);
      if (!values.json) console.log(`sha256    ${hash}  (computed locally — the file was not uploaded)`);
    } else if (values.store) {
      fail('--store needs the <file> itself, not --hash.');
    }

    const proof = await client.create({
      hash,
      name,
      size,
      mimeType,
      metadata: parseMetadata(values.meta),
      qualified: values.qualified,
      group: values.group,
      note: values.note,
    });
    printProof(proof);
    if (proof.created === false && !values.json) {
      console.log('\nAlready protected — this is the existing proof.');
    }

    if (values.store) {
      const stored = await client.putOriginal(proof.id, readFileSync(target), { contentType: mimeType });
      if (!values.json) console.log(`original  in custody (${stored.original?.size_bytes ?? size} bytes)`);
    }

    if (values.wait) {
      if (!values.json) console.log('');
      await watch(client, proof.id);
    } else if (!isAnchored(proof) && !values.json) {
      console.log(`\nAccepted. Anchored in minutes — track it with: sellat watch ${proof.id}`);
    }
  } else if (command === 'status' || command === 'get') {
    const [id] = args;
    if (!id) fail(`${command} needs a proof id.`);
    printProof(await makeClient().get(id));
  } else if (command === 'watch') {
    const [id] = args;
    if (!id) fail('watch needs a proof id.');
    await watch(makeClient(), id);
  } else if (command === 'seal') {
    const [id] = args;
    if (!id) fail('seal needs a proof id.');
    const result = await makeClient().seal(id);
    if (values.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (result.qualified?.state === 'issued') {
      const q = result.qualified;
      console.log(`qualified issued · ${q.authority} · ${q.time}${result.created === false ? ' (already sealed)' : ''}`);
      console.log(`serial    ${q.serial_number}`);
      console.log(`tsr       ${q.tsr_url}`);
      console.log(`seals     ${result.seals_remaining} left on the account`);
    } else {
      console.log(`qualified ${result.qualified?.state ?? 'pending'} — ${result.message ?? 'run "sellat seal" again in a moment.'}`);
    }
  } else if (command === 'list') {
    const client = makeClient();
    const group = values.group ? (await resolveGroup(client, values.group)).id : undefined;
    const page = await client.list({ limit: values.limit, cursor: values.cursor, group });
    if (values.json) {
      console.log(JSON.stringify(page, null, 2));
    } else {
      for (const p of page.data) {
        console.log(`${p.id}  ${p.state.padEnd(9)}  ${short(p.hash)}  ${p.qualified ? 'sealed  ' : '        '}${p.name ?? ''}`);
      }
      if (page.next_cursor) console.log(`\nmore: sellat list --cursor ${page.next_cursor}`);
    }
  } else if (command === 'groups') {
    const page = await makeClient().groups({ limit: values.limit, cursor: values.cursor, lang: values.lang });
    if (values.json) {
      console.log(JSON.stringify(page, null, 2));
    } else {
      for (const g of page.data) printGroup(g);
      if (!page.data.length) console.log('No groups yet. Stamp with --group <name> to start one.');
      if (page.next_cursor) console.log(`\nmore: sellat groups --cursor ${page.next_cursor}`);
    }
  } else if (command === 'link') {
    const [ref] = args;
    if (!ref) fail('link needs a <group>: the name you stamped with, or its id.');
    const client = makeClient();
    const group = await resolveGroup(client, ref);
    const link = values.off
      ? await client.closeLink(group.id, { lang: values.lang })
      : await client.openLink(group.id, { lang: values.lang });
    if (values.json) {
      console.log(JSON.stringify({ group: { id: group.id, name: group.name, proofs: group.proofs }, link }, null, 2));
    } else if (values.off) {
      console.log(`link      paused — the URL no longer opens. Nothing was deleted.`);
    } else {
      console.log(`group     ${group.name}  (${group.proofs} proofs)`);
      console.log(`link      ${link.url}`);
      console.log('\nAnyone with this link sees the group\'s name and each proof\'s name, and can check them without an account.');
    }
  } else if (command === 'account') {
    const a = await makeClient().account();
    if (values.json) {
      console.log(JSON.stringify(a, null, 2));
    } else {
      console.log(`plan      ${a.plan}`);
      console.log(`seals     ${a.seals.remaining} left (${a.seals.welcome_remaining} welcome + ${a.seals.pack_remaining} pack) · buy: ${a.seals.buy_url}`);
      console.log(`custody   ${a.custody.available ? `${a.custody.used_bytes} of ${a.custody.max_account_bytes} bytes used` : 'not available'}`);
      console.log(`proofs    ${a.proofs.used_today} of ${a.proofs.daily_limit} today`);
    }
  } else if (command === 'download') {
    const [id, what] = args;
    if (!id || !what) fail('download needs <id> and one of: certificate, evidence, tsr, original.');
    const client = makeClient();
    const lang = values.lang ?? 'en';
    if (what === 'certificate') save(await client.certificate(id, { lang }), `sellat-${id}.pdf`);
    else if (what === 'evidence') save(await client.evidence(id, { lang }), `sellat-${id}-evidence.zip`);
    else if (what === 'tsr') save(await client.tsr(id), `sellat-${id}.tsr`);
    else if (what === 'original') save(await client.getOriginal(id), `sellat-${id}-original`);
    else fail(`unknown download "${what}". Use: certificate, evidence, tsr, original.`);
  } else if (command === 'original') {
    const [action, id, file] = args;
    const client = makeClient();
    if (action === 'put') {
      if (!id || !file) fail('original put needs <id> and <file>.');
      printProof(await client.putOriginal(id, readFileSync(file), { contentType: mimeTypeFor(file) }));
    } else if (action === 'get') {
      if (!id) fail('original get needs <id>.');
      save(await client.getOriginal(id), `sellat-${id}-original`);
    } else if (action === 'delete') {
      if (!id) fail('original delete needs <id>.');
      const result = await client.deleteOriginal(id);
      console.log(`custody ended${result.purged ? '' : ' (deletion queued)'} — the proof is untouched.`);
    } else {
      fail('original needs: put <id> <file> | get <id> | delete <id>.');
    }
  } else if (command === 'trace') {
    await traceCommand(args);
  } else {
    fail(`unknown command "${command}". See: sellat --help`);
  }
} catch (error) {
  if (error instanceof SellatApiError) {
    fail(error.message);
  }
  throw error;
}
