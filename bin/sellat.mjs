#!/usr/bin/env node
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs } from 'node:util';
import { createClient, isAnchored, isFailed, SellatApiError } from '../src/api.mjs';
import { checkReceipts, fromJsonl, jcs, readTraceFile, toExport, toJsonl, verifyEntries, verifyRows, verifySignature } from '../src/trace.mjs';
import { trustedKeys } from '../src/trace-keys.mjs';
import { keepReceipt, readReceipts, receiptsPath } from '../src/receipts.mjs';
import { fileSize, mimeTypeFor, nameFromFilename, sha256File } from '../src/hash.mjs';
import { checkEvidence, evidenceDir, keepEvidence, looksLikeZip, openPack, packEvidence, readIndex, readKept, unlistedFiles } from '../src/evidence.mjs';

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
                    [--model <id>] [--input-hash <sha256>] [--idempotency-key <k>] [--qualified] [--store | --no-store]
                    [--evidence <field>=<path>]... [--no-evidence]
                                          --evidence hashes that file here, records its hash in <field>
                                          (a detail key such as response_hash, or input_hash / output_hash)
                                          and keeps a copy on this machine; --file is kept the same way
  sellat trace evidence [<trace-id>] [--step <n> [--field <f>] --out <path>] [--dir <folder>]
                                          the files kept for a trace, each checked against its step;
                                          --step --out gives back the exact file of one step
  sellat trace pack [<trace-id>] [--out <file.zip>] [--with-hidden]
                                          one ZIP: trace.json + every kept file + receipts, checkable
                                          without Sellat (sellat-verify trace <file.zip> --fetch)
  sellat trace end [<trace-id>] [--qualified]   the close record; --qualified seals it (one seal, the whole trace)
  sellat trace show [<trace-id>] [--out <trace.json>] [--with-hidden]   records, checked on this machine; --out saves them
                                          with their proof ids, hidden steps as on the link (--with-hidden: in full, for you only)
  sellat trace hide <n> [<n>...] | --none [<trace-id>]   which steps the link hides (the whole set, replaced; says what shows again)
  sellat trace verify <file> [--dir <folder>]   check an exported trace offline (.jsonl, a link's trace.json,
                                          or a pack .zip); with a pack or --dir, its evidence too
                                          exit 0 closed and intact · 4 intact but open, or not fully checked (a
                                          signature or receipt this CLI cannot check, an unsigned trace whose
                                          recorder signs or is unknown) · 1 broken · 2 file not found
  sellat trace receipts [<trace-id>]      where this machine keeps the signed records it was handed, and how many

Sellat signs every record of a trace when it arrives, and the answer to
"trace start", "trace step" and "trace end" is that signed record. The CLI
keeps each one as a receipt (~/.sellat/receipts/<trace-id>.jsonl, readable by
you only; SELLAT_RECEIPTS_DIR moves them, SELLAT_RECEIPTS=off keeps none) —
only a record of that trace whose signature verifies — and compares them
with the trace whenever it reads it back: a trace shown later with another
record at some place contradicts them. A receipt holds what the
step said, hidden on the link or not: keep the file as you keep the work.
When Sellat cannot sign for a moment it writes nothing and says so; the CLI
sends the same request again by itself, a few times, before giving up.

Exit codes of "trace step": 3 when the step is recorded but something asked
for was not done (its original not kept, its file's seal not issued).
"trace end": 1 when the trace read back is not closed, 3 when it closed but
its qualified seal was not issued. Any command: 2 for a wrong option.

The file is hashed locally and its bytes never leave your machine, unless you
ask for custody: "--store", "original put", or a trace opened with "--store",
which keeps the original of every step (each step says so before uploading;
"--no-store" skips one). What is sent for a file is its SHA-256, its name, its
size and its type.

A group is one job in several steps: stamp each step with the same --group
and its own --name, then "sellat link" gives one URL where a person reads the
steps in order and checks each one, without an account. Nothing is public
until you run "sellat link"; whoever has the URL sees the group's name and
each step's name and note. <group> is the name you used, or the group's id.
--note is one optional line about the file (up to 200 characters); it is
shown with it, is not part of the proof, and stamping the same file again
with another --note replaces it.

A trace is a group whose records are chained: each record carries the
SHA-256 of the one before it and is dated on a public network within
minutes. From then on no step can be changed, removed or reordered without
it showing: a rewritten trace would carry later dates. "trace end" writes a
close record that commits to all of them. The records follow the IETF draft «Agent Audit Trail» (-09):
--type is one of tool_call, tool_response, decision, delegation, escalation,
error, with the --detail keys that type requires (decision: decision_type;
tool_call: tool_name, parameters_hash; …). Use --detail-json for numbers and
booleans. <trace-id> defaults to $SELLAT_TRACE_ID.

Some evidence changes right after it is sealed: a log keeps growing, a
document is edited again. A proof only covers the exact bytes that were
hashed, so keep those bytes: "--store" puts the original in Sellat's custody
(on "trace start", for every step), or keep a frozen copy yourself and never
touch it. Without the exact original, a proof of a file shows nothing.

A hash backs nothing unless someone still has the bytes it was computed from.
So the CLI keeps them, on this machine, as it hashes them: every "--file" and
every "--evidence <field>=<path>" (a page the agent read, an answer it
wrote, its reasoning: anything whose hash goes in the step) is copied to
~/.sellat/evidence/<trace-id>/ (SELLAT_EVIDENCE_DIR moves it,
SELLAT_EVIDENCE=off or --no-evidence keeps nothing). Nothing is sent: the
step still carries only the hash. "trace evidence" lists them and checks
each against its step, or gives back one step's exact file; "trace pack"
makes one ZIP that anyone checks without Sellat. The evidence shows which
exact bytes a hash is of; not that a tool really answered them, nor that
the agent's conclusions are right. On a machine that does not last (a cloud
sandbox), hand the ZIP over before the session ends.

A trace's link ("sellat link <name>") shows every record: the type of each
step, its details (an error message, a tool's name), the agent's and the
principal's ids, the file names. Put nothing in --detail you would not show,
and hide a step with "trace hide <n>": its place and its hash stay, its
content does not leave Sellat. Hiding is not erasing: a record is for good.

Add --json to any command to get the API's answer as is.

Configuration:
  SELLAT_API_TOKEN   API key (or --token). Create one: https://sellat.app/dashboard#api-keys
  SELLAT_API_URL     API base URL (default: https://sellat.app)
`;

/**
 * Everything this command prints passes through here: control characters
 * (terminal escapes) and the marks that reorder or break a line (bidi
 * overrides, line and paragraph separators) become spaces, wherever the text
 * came from — the server, a file, a proof. Newlines and tabs this program
 * writes itself are kept (third review: print paths were still raw).
 */
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u2028\u2029]/g;
for (const stream of ['log', 'error']) {
  const write = console[stream].bind(console);
  console[stream] = (...parts) => write(...parts.map((part) => (typeof part === 'string' ? part.replace(UNSAFE, ' ') : part)));
}

/** A wrong option is a usage error (2), never a stack trace read as «broken» (1). */
function parseOptions(config) {
  try {
    return parseArgs(config);
  } catch (error) {
    console.error(`error: ${error.message}. See: sellat --help`);
    process.exit(2);
  }
}

const { values, positionals } = parseOptions({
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
    'no-store': { type: 'boolean' },
    none: { type: 'boolean' },
    'with-hidden': { type: 'boolean' },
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
    evidence: { type: 'string', multiple: true },
    'no-evidence': { type: 'boolean' },
    dir: { type: 'string' },
    step: { type: 'string' },
    field: { type: 'string' },
  },
  allowPositionals: true,
});

const [command, ...args] = positionals;

if (values.help || !command) {
  console.log(HELP);
  process.exit(command ? 0 : 2);
}

/**
 * Text from the server or from a file, made safe to print: control characters
 * (terminal escapes included) become spaces, so nothing received can steer the
 * terminal or fake a line such as «chain intact» (second review, R14).
 */
const plain = (value) => String(value ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u2028\u2029]/g, ' ');

function fail(message) {
  console.error(`error: ${plain(message)}`);
  process.exit(1);
}

/** `trace verify` keeps 1 for «broken», as sellat-verify does: anything that stops the check itself is 2. */
function failUsage(message) {
  console.error(`error: ${plain(message)}`);
  process.exit(2);
}

function makeClient() {
  const baseUrl = process.env.SELLAT_API_URL ?? 'https://sellat.app';
  if (!/^https?:\/\/[^/\s]+/i.test(baseUrl)) fail(`SELLAT_API_URL must start with https:// (got "${baseUrl}").`);
  try {
    return createClient({
      token: values.token ?? process.env.SELLAT_API_TOKEN,
      baseUrl,
      // Said on stderr: the wait is not part of any output a program reads.
      onSigningRetry: ({ attempt, attempts, waitSeconds }) =>
        console.error(`waiting   Sellat could not sign right now and wrote nothing: sending it again in ${waitSeconds} s (${attempt + 1} of ${attempts})`),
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

/** The Idempotency-Key of the step being sent, for the messages that ask to send it again. */
let stepKey = null;

/** A file kept in custody is read whole, once: no custody plan holds more than this. */
const CUSTODY_READ_MAX = 256 * 1024 * 1024;
/** A file kept as evidence on this machine is read whole, once, too: larger ones are hashed, not kept. */
const EVIDENCE_READ_MAX = 256 * 1024 * 1024;
/** A detail key an --evidence may fill. */
const DETAIL_KEY = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

/**
 * The files of --evidence <field>=<path>: each read once and hashed here, its
 * hash put in the step (a detail key, or the record's input_hash / output_hash),
 * its bytes held to be kept once the step is recorded. "-" reads standard input.
 */
function stepEvidence(detail, inputHash, hasFile) {
  const items = [];
  let outputHash;
  for (const entry of values.evidence ?? []) {
    const eq = entry.indexOf('=');
    if (eq < 1 || eq === entry.length - 1) fail(`--evidence expects <field>=<path>, got "${entry}"`);
    const key = entry.slice(0, eq);
    const path = entry.slice(eq + 1);
    if (key !== 'input_hash' && key !== 'output_hash' && !DETAIL_KEY.test(key)) fail(`--evidence: "${key}" is not a detail key (letters, digits, _ . -; up to 64).`);
    let bytes;
    try {
      if (path !== '-' && statSync(path).size > EVIDENCE_READ_MAX) fail(`${path} is larger than 256 MB: send its hash with --detail and keep a frozen copy yourself.`);
      bytes = readFileSync(path === '-' ? 0 : path);
    } catch (error) {
      fail(`could not read ${path} for --evidence: ${error.code ?? error.message}`);
    }
    const hash = createHash('sha256').update(bytes).digest('hex');
    let field;
    if (key === 'input_hash') {
      if (inputHash !== undefined && inputHash.toLowerCase() !== hash) fail(`--input-hash and --evidence input_hash=${path} disagree: the file's SHA-256 is ${hash}.`);
      inputHash = hash;
      field = 'input_hash';
    } else if (key === 'output_hash') {
      if (hasFile || outputHash !== undefined) fail('the step has one output hash: --evidence output_hash=… goes without --file, --hash or another output_hash.');
      outputHash = hash;
      field = 'output_hash';
    } else {
      if (Object.hasOwn(detail, key) && String(detail[key]).toLowerCase() !== hash) fail(`--detail ${key} and --evidence ${key}=${path} disagree: the file's SHA-256 is ${hash}.`);
      detail[key] = hash;
      field = `action_detail.${key}`;
    }
    items.push({ field, bytes, name: path === '-' ? null : basename(path) });
  }
  return { items, inputHash, outputHash };
}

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
    if (verdict.firstBroken.problem === 'receipt') {
      console.log('          The trace shown is not the one this machine was handed: a receipt kept here names another record at that place.');
    } else if (verdict.firstBroken.problem === 'signature') {
      console.log("          That record does not carry a valid signature of its recorder: it was changed, or was not written by it.");
    }
    return;
  }
  const state =
    verdict.completeness === 'closed'
      ? 'closed'
      : 'open: without a close record nobody can tell whether records are missing at the end';
  console.log(`${label} chain intact · ${state} (${verdict.records} records)`);
  const signs = verdict.signatures;
  const who = verdict.recorder;
  // Quoted, so an address that only looks like a known one shows what it is.
  const recorder = who?.name ? `«${plain(who.name)}»` : 'a recorder it does not name';
  if (signs?.state === 'verified') {
    console.log(`          signed: ${signs.signed} record(s) carry the signature of ${recorder}, each checked against the keys this CLI carries.`);
    if (who?.test) console.log(`          ${recorder} is a deployment for trials, not the service.`);
  } else if (signs?.state === 'unchecked') {
    console.log(`          signed with a key, or in a way, this CLI cannot check (${plain(signs.kids.join(', '))}): NOT checked.`);
    console.log(who?.known ? '          Update sellat-cli: it may not carry the newest key yet.' : "          With the recorder's key document: npx sellat-verify trace <trace.json> --keys=<file>");
  } else if (signs && !who?.known) {
    console.log(`          not signed, and its recorder (${recorder}) is not one this CLI knows.`);
  } else if (signs && who?.signingSince) {
    console.log(`          not signed: it states a time before ${recorder} began to sign its records. Only its dates can show that:`);
    console.log('          npx sellat-verify trace <trace.json> --fetch');
  } else if (signs) {
    console.log(`          not signed: ${recorder} does not sign its records.`);
  }
  const held = verdict.receipts;
  if (held) {
    if (held.unreadable) console.log(`warning   ${held.unreadable} line(s) of ${plain(held.path)} cannot be read: those receipts are lost.`);
    if (held.receipts) {
      const unchecked = held.problems.filter((one) => one.problem === 'unknown_key' || one.problem === 'bad_receipt').length;
      console.log(`receipts  ${held.matched} of ${held.receipts} kept on this machine are the record at their place${unchecked ? ` (${unchecked} could not be checked)` : ''}.`);
    } else if (signs?.state !== 'none') {
      // Said, so that silence is never taken for «compared, and they agree».
      console.log(`receipts  none kept on this machine for trace ${plain(held.traceId ?? '?')}: nothing to compare it with.`);
    }
  }
  if (verdict.withheld) {
    console.log(`          ${verdict.withheld} record(s) hidden by the owner: their place and hash are in the chain, their content was not checked.`);
    if (verdict.completeness !== 'closed' && verdict.linkedFrom > 0) {
      console.log(`          Open trace: only records ${verdict.linkedFrom}–${verdict.anchorIndex} are chained to its last visible record.`);
    }
  }
}

/**
 * The same codes as `sellat-verify trace`: 0 intact and closed, 4 intact but
 * open or not fully checked, 1 broken. Not fully checked: a signature or a
 * receipt that could not be checked, a receipts file with lines that cannot
 * be read, an unsigned trace that claims to predate its recorder's
 * signatures (only dates show that, and this command reads none), or — once
 * some recorder known here signs — an unsigned trace of an unknown recorder.
 */
function verdictCode(verdict) {
  if (verdict.integrity !== 'intact') return 1;
  const held = verdict.receipts;
  const receiptsUnchecked = Boolean(held && (held.unreadable || held.problems.length));
  const unsigned = verdict.signatures?.state === 'none';
  const who = verdict.recorder;
  const unsignedInDoubt = unsigned && who && ((who.known && Boolean(who.signingSince)) || (!who.known && trust.signingLive));
  return verdict.completeness === 'closed' && verdict.signatures?.state !== 'unchecked' && !receiptsUnchecked && !unsignedInDoubt ? 0 : 4;
}

/** Whose signatures count here: the keys this CLI carries, each for the recorder it belongs to. */
const trust = trustedKeys();
const signed = { keyOf: trust.keyOf, signingSince: trust.signingSince };

/**
 * The receipts kept on this machine against a trace as it is shown now. One
 * that the trace contradicts — another record at its place, no entry there,
 * another trace — breaks the verdict: that is what a receipt is for.
 */
function withReceipts(verdict, entries, traceId, carried = []) {
  const local = readReceipts(traceId);
  // The receipts kept on this machine, and those a pack carries: each must match the trace.
  // One receipt held twice (here and in the pack) counts once.
  const unique = new Map();
  for (const record of [...local.records, ...carried]) {
    let key;
    try {
      key = jcs(record);
    } catch {
      key = Symbol('unreadable');
    }
    unique.set(key, record);
  }
  const kept = { ...local, records: [...unique.values()] };
  // Whose trace this says it is: for what a missing signature means.
  const recorder = trust.recorder(entries[0]?.record);
  const receipts = { ...checkReceipts(entries, kept.records, { keyOf: trust.keyOf }), unreadable: kept.unreadable, path: kept.path, traceId };
  const contradicted = receipts.problems.find((one) => ['differs', 'missing', 'other_trace'].includes(one.problem));
  if (verdict.integrity === 'intact' && contradicted) {
    return { ...verdict, integrity: 'broken', firstBroken: { index: contradicted.sequence ?? 0, problem: 'receipt' }, receipts, recorder };
  }
  return { ...verdict, receipts, recorder };
}

/** Keeps the signed record an answer carries, and says where — or why not — without ever failing the command. */
function receipt(traceId, record) {
  if (!record || typeof record !== 'object' || typeof record.signature !== 'string') return;
  // A receipt is worth keeping only if it is what it says: of this trace, and signed by its recorder.
  // One that is not would be useless the day it is needed, or worse, would contradict the real trace.
  if (record.session_id !== traceId) {
    console.error(`warning: the answer carries a record of another trace (${plain(record.session_id)}): no receipt was kept.`);
    return;
  }
  const key = trust.keyOf(record.signer_kid, record);
  if (key && !verifySignature(record, key)) {
    console.error('warning: the signature on the record just answered does not verify with its recorder\'s key: no receipt was kept. Check the trace: sellat trace show');
    return;
  }
  const kept = keepReceipt(traceId, record);
  // On stderr when the output is for a program, so --json and --id-only stay what they were.
  const say = values.json || values['id-only'] ? console.error : console.log;
  if (kept.kept) say(`receipt   kept in ${kept.path}${key ? '' : ' — not checked: signed with a key this CLI does not carry'}`);
  else if (kept.error) console.error(`warning: the record is written, but its receipt could not be kept in ${plain(kept.path)}: ${plain(kept.error)}`);
}

/**
 * Every record of a trace from the API, checked here: each hashes to what the
 * server stored, the chain holds, and the head the server states is the one
 * the records lead to.
 */
async function fetchAndCheck(client, id) {
  const { view, rows } = await client.traceWithRecords(id);
  let verdict = verifyRows(rows, signed);
  if (verdict.integrity === 'intact' && (rows.length !== view.records || verdict.headSha256 !== view.head?.record_sha256)) {
    verdict = { ...verdict, integrity: 'broken', firstBroken: { index: Math.max(0, rows.length - 1), problem: 'head_mismatch' } };
  }
  // The trace that was asked for, by the id that was asked: the server does not get to name another one.
  if (verdict.integrity === 'intact' && (view.id !== id || rows[0]?.record?.session_id !== id)) {
    verdict = { ...verdict, integrity: 'broken', firstBroken: { index: 0, problem: 'other_trace' } };
  }
  verdict = withReceipts(verdict, rows.map((row) => ({ record: row?.record })), id);
  return { view, rows, verdict };
}

/** What a field is called on screen: the detail key, or the record's own field. */
const fieldName = (field) => String(field).replace(/^action_detail\./, '');

/** The evidence of a trace against its steps, as `checkEvidence` reads it. */
function printEvidence(report, where, only = null) {
  const items = only ?? report.items;
  // A long list is cut, not flooded: --json gives every item.
  for (const item of items.slice(0, 200)) {
    const state = item.step === 'other-trace' ? 'kept for another trace: not compared' : item.step === 'repeated' ? 'a second file for one step and field: not compared' : item.file !== 'ok' ? `file ${item.file}` : item.step === 'matches' ? 'matches its step' : item.step === 'hidden' ? 'step hidden on this copy: not compared' : `step ${item.step}`;
    console.log(`#${plain(item.sequence).padEnd(4)} ${plain(fieldName(item.field)).padEnd(18)} ${plain(short(item.sha256))}  ${plain(item.size ?? '?')} B  ${plain(item.name ?? '')}  · ${state}`);
  }
  if (items.length > 200) console.log(`… and ${items.length - 200} more: --json lists every one`);
  if (only) return;
  const total = report.matched + report.uncovered.length;
  console.log('');
  console.log(`evidence  ${report.items.length} file(s)${where ? ` in ${plain(where)}` : ''}: ${report.foreign ? 'they were kept for ANOTHER trace: none is compared' : report.ok ? 'every one is the file its step recorded' : 'NOT all of them match: see above'}`);
  console.log(`backed    ${report.matched} of the ${total} content hash(es) in the trace have their exact file`);
  if (report.uncovered.length) {
    const list = report.uncovered.slice(0, 8).map((one) => `#${one.sequence} ${fieldName(one.field)}`).join(', ');
    console.log(`without   ${plain(list)}${report.uncovered.length > 8 ? `, and ${report.uncovered.length - 8} more` : ''}: the step says the hash, nobody can show the bytes`);
  }
  console.log('          (the files show which exact bytes each hash is of; not that a tool answered them, nor that the agent was right)');
}

/** Hidden on the link: the positions to withhold from a copy that is passed on, or a stop. */
function withheldFrom(view) {
  const hiddenList = view.hidden;
  const hiddenKnown = Array.isArray(hiddenList) && hiddenList.every((value) => Number.isSafeInteger(value) && value >= 0);
  if (!hiddenKnown && !values['with-hidden']) {
    fail('the server did not say which steps its link hides, so nothing was saved: add --with-hidden for a full copy you keep to yourself.');
  }
  return { hidden: new Set(hiddenKnown ? hiddenList : []), withhold: values['with-hidden'] ? new Set() : new Set(hiddenKnown ? hiddenList : []) };
}

function printTrace(view) {
  console.log(`trace     ${plain(view.id)}`);
  console.log(`name      ${plain(view.name)}`);
  console.log(`state     ${plain(view.state)} · ${plain(view.records)} records`);
  const declared = view.declared_by_agent ?? {};
  console.log(`agent     ${plain(declared.agent_id)} ${plain(declared.agent_version)}  (declared by the agent)`);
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
    else printTrace(view);
    receipt(view.id, view.record_list?.[0]?.record);
    if (!values['id-only'] && !values.json) console.log(`\nNext: export SELLAT_TRACE_ID=${view.id}`);
  } else if (action === 'step') {
    const id = traceIdFrom(rest[0]);
    if (!values.type) fail('trace step needs --type: tool_call, tool_response, decision, delegation, escalation or error.');
    if (values.store && values['no-store']) fail('--store and --no-store cannot go together.');
    if (values.file && values.hash) fail('send --file or --hash, not both.');
    if (values.store && !values.file) fail('--store needs the file itself: --file <path>.');
    if (values.qualified && !values.file && !values.hash) fail('--qualified seals a file: add --file <path> or --hash <sha256>.');

    // Whether the original goes to custody is settled before the file is read: asked on this
    // step, refused on this step, or the trace's own setting from when it was opened.
    let keep = false;
    let keepWhy = '';
    if (values.file) {
      if (values.store) keep = true;
      else if (!values['no-store']) {
        keep = (await client.trace(id, { limit: 1 })).keeps_originals === true;
        keepWhy = ' — this trace keeps originals, set when it was opened ("--no-store" skips this one)';
      }
    }

    // The evidence kept on this machine: what --evidence names, and the file of --file.
    const keepsEvidence = values['no-evidence'] !== true && evidenceDir(id) !== null;
    const detail = stepDetail();
    const asked = stepEvidence(detail, values['input-hash'], Boolean(values.file || values.hash));
    const evidence = asked.items;
    let evidenceNote = null;

    let file;
    let bytes = null;
    if (values.file) {
      let hash;
      const size = fileSize(values.file);
      if (keep || (keepsEvidence && size <= EVIDENCE_READ_MAX)) {
        // Read once: the bytes that are hashed are the bytes that are kept, even if the file changes meanwhile.
        if (keep && size > CUSTODY_READ_MAX) fail(`${values.file} is too large to keep in custody. Use --no-store and keep a frozen copy yourself.`);
        bytes = readFileSync(values.file);
        hash = createHash('sha256').update(bytes).digest('hex');
      } else {
        hash = await sha256File(values.file);
      }
      file = { hash, name: values.name ?? nameFromFilename(basename(values.file)), size: bytes ? bytes.length : size, mime_type: mimeTypeFor(values.file) };
      if (keepsEvidence) {
        if (bytes) evidence.push({ field: 'output_hash', bytes, name: basename(values.file) });
        else evidenceNote = `${values.file} is larger than 256 MB: it was hashed, not kept as evidence. Keep a frozen copy yourself.`;
      }
      if (!values.json) console.log(`sha256    ${hash}  (computed locally)`);
    } else if (values.hash) {
      file = { hash: values.hash.toLowerCase(), ...(values.name ? { name: values.name } : {}) };
    }
    if (file && values.qualified) file.qualified = true;
    if (keep) {
      // Said before anything is sent, on stderr with --json, so a script or an agent sees it too.
      const notice = `custody   the original will be uploaded after the step is recorded${keepWhy}`;
      if (values.json) console.error(notice);
      else console.log(notice);
    }
    // The key of this step, the caller's or one made here: named whenever the step must be sent again.
    stepKey = values['idempotency-key'] ?? randomUUID();
    const result = await client.traceStep(id, {
      actionType: values.type,
      actionDetail: detail,
      outcome: values.outcome,
      recordPhase: values.phase,
      modelId: values.model,
      inputHash: asked.inputHash,
      outputHash: asked.outputHash,
      file,
      idempotencyKey: stepKey,
    });

    let stored = null;
    let storeProblem = null;
    const alreadyKept = Boolean(result.file?.original);
    if (keep && !alreadyKept) {
      // Also on a retry: a step recorded whose upload was lost is completed here.
      if (!result.file?.id) {
        storeProblem = 'the step is recorded, but the server named no file to keep the original under.';
      } else {
        try {
          stored = await client.putOriginal(result.file.id, bytes, { contentType: file.mime_type });
        } catch (error) {
          storeProblem = `the step is recorded, but the original was not kept: ${error.message} — retry this same command with --idempotency-key ${stepKey}, or "sellat original put ${result.file.id} <the exact file>".`;
        }
      }
    } else if (!values.file && values.hash && result.trace?.keeps_originals && !alreadyKept) {
      storeProblem = `this trace keeps originals, but --hash sent no file: upload it with "sellat original put ${result.file?.id ?? '<file id>'} <file>".`;
    }
    // The bytes behind the step's hashes, kept here now that the step is recorded at its place.
    let kept = null;
    if (keepsEvidence && evidence.length) {
      kept = Number.isSafeInteger(result.sequence)
        ? keepEvidence(id, result.sequence, evidence)
        : { dir: evidenceDir(id), kept: 0, problem: 'the server did not say at which place the step was recorded: its evidence was not kept.' };
      if (kept.problem) evidenceNote = kept.problem;
    }
    if (values.json) {
      console.log(JSON.stringify({ ...result, original: stored?.original ?? result.file?.original ?? null, original_error: storeProblem, evidence: kept ? { dir: kept.dir, kept: kept.kept, error: kept.problem } : null }, null, 2));
    } else {
      const record = result.record ?? {};
      console.log(`record    #${plain(result.sequence)} ${plain(record.action_type)} · ${plain(record.outcome)}${result.replayed ? ' (already recorded)' : ''}`);
      console.log(`hash      ${plain(result.record_sha256)}`);
      console.log(`after     ${plain(short(record.prev_hash))}`);
      if (result.file) console.log(`file      ${plain(result.file.id)}  ${plain(result.file.name)}`);
      if (stored || alreadyKept) console.log(`original  in custody (${(stored ?? result.file).original?.size_bytes ?? file?.size ?? '?'} bytes)`);
      else if (values.file && !keep) console.log('original  stays on this machine: its bytes were not sent. Keep it exactly as it is.');
      if (kept?.kept) console.log(`evidence  ${kept.kept} file(s) kept here, not sent: ${plain(kept.dir)}`);
    }
    if (evidenceNote) {
      console.error(`warning: ${plain(evidenceNote)}`);
      // Exit 3 only when evidence was asked for; a plain --file keeps its copy as a courtesy.
      if (values.evidence?.length) process.exitCode = 3;
    }
    receipt(id, result.record);
    const seal = result.file?.qualified;
    if (seal?.state === 'not_issued') {
      // The step and the file's proof exist; only the seal did not come out.
      console.error(`warning: the step is recorded, but the file's qualified seal was not issued (${plain(seal.code)}): ${plain(seal.message)} — "sellat seal ${plain(result.file.id)}" when there is a seal to spend.`);
      process.exitCode = 3;
    }
    if (storeProblem) {
      console.error(`warning: ${plain(storeProblem)}`);
      process.exitCode = 3;
    }
  } else if (action === 'end') {
    const id = traceIdFrom(rest[0]);
    let closed;
    try {
      closed = await client.closeTrace(id, { qualified: values.qualified === true });
    } catch (error) {
      // Closed, but its seal did not come out: like a step whose seal was not issued, exit 3,
      // never the 1 of «not closed» (third review).
      if (error instanceof SellatApiError && error.details?.trace_state === 'closed') {
        console.error(`warning: the trace is closed, but its qualified seal was not issued: ${error.message} — "sellat trace end --qualified" again when there is a seal to spend.`);
        process.exit(3);
      }
      throw error;
    }
    // The answer carries only the close record: its receipt is kept, then the chain is read back and checked here.
    const last = closed.record_list?.at(-1)?.record;
    if (last?.action_detail?.event === 'session_end') receipt(closed.id ?? id, last);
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
    else if (verdict.completeness !== 'closed') {
      // The server said it closed the trace, and the records read back say otherwise.
      console.error('warning: the trace read back has no close record.');
      process.exitCode = 1;
    }
  } else if (action === 'show') {
    const { view, rows, verdict } = await fetchAndCheck(client, traceIdFrom(rest[0]));
    // A chain that does not hold is never written to disk as if it were evidence.
    const writes = values.out && verdict.integrity === 'intact';
    // The file is what gets passed on: a step hidden on the link stays hidden in it, unless the
    // owner asks for the full copy. A .jsonl has no way to hide one (second review, R4).
    // Fail closed: without a list of positions it cannot be told what the link hides (third review).
    const hiddenList = view.hidden;
    const hiddenKnown = Array.isArray(hiddenList) && hiddenList.every((value) => Number.isSafeInteger(value) && value >= 0);
    if (values.out && !hiddenKnown && !values['with-hidden']) {
      fail('the server did not say which steps its link hides, so nothing was saved: add --with-hidden for a full copy you keep to yourself.');
    }
    const hiddenNow = new Set(hiddenKnown ? hiddenList : []);
    const withhold = values['with-hidden'] ? new Set() : hiddenNow;
    if (writes && values.out.endsWith('.jsonl') && withhold.size) {
      failUsage(`${hiddenNow.size} step(s) are hidden on the link and a .jsonl cannot hide them: save as .json, or add --with-hidden for a full copy you keep to yourself.`);
    }
    // What was written as hidden, counted from the rows themselves, not from the list.
    const writtenHidden = rows.filter((row) => withhold.has(row.sequence)).map((row) => row.sequence);
    if (writes) {
      writeFileSync(values.out, values.out.endsWith('.jsonl') ? toJsonl(rows) : toExport(view, rows, withhold));
    }
    if (values.json) {
      console.log(JSON.stringify({ ...view, record_list: rows, next_from: null, checked_here: verdict }, null, 2));
    } else {
      printTrace(view);
      if (view.keeps_originals) console.log('originals kept in custody: every "trace step --file" uploads its file');
      console.log('');
      const hidden = hiddenNow;
      for (const row of rows) {
        const r = row.record ?? {};
        const what = r.action_type === 'lifecycle' ? r.action_detail?.event : `${r.action_type} · ${r.outcome}`;
        console.log(`#${plain(row.sequence).padEnd(4)} ${plain(r.timestamp)}  ${plain(what)}${r.output_hash ? `  file ${plain(short(r.output_hash))}` : ''}${hidden.has(row.sequence) ? '  (hidden on the link)' : ''}`);
      }
      console.log('');
      printVerdict(verdict, 'checked  ');
      console.log('          (every hash recomputed here. This shows the records are consistent, not when they existed:');
      console.log('           for the dates, save it with --out trace.json and run: npx sellat-verify trace trace.json --fetch)');
      if (writes) {
        console.log(`saved     ${values.out}`);
        if (writtenHidden.length) console.log(`          steps ${writtenHidden.join(', ')} written as on the link: place and hash, no content. --with-hidden keeps them, for you only.`);
        else if (hiddenNow.size) console.log(`          with steps ${[...hiddenNow].join(', ')} in full, though the link hides them: keep this file to yourself.`);
      }
      else if (values.out) console.log(`not saved ${values.out}: the chain does not hold.`);
    }
    if (verdict.integrity !== 'intact') process.exitCode = 1;
  } else if (action === 'hide') {
    const UUIDISH = /^[0-9a-f]{8}-[0-9a-f]{4}-/i;
    const id = traceIdFrom(rest.find((value) => UUIDISH.test(value)));
    const numbers = rest.filter((value) => !UUIDISH.test(value));
    if (values.none ? numbers.length > 0 : numbers.length === 0) {
      fail('trace hide needs the positions of the steps to hide (as "trace show" numbers them), or --none to show them all again.');
    }
    if (!numbers.every((value) => /^\d{1,9}$/.test(value))) fail('trace hide takes record positions: whole numbers, as "trace show" numbers them.');
    const sequences = numbers.map((value) => Number(value));
    // The set is replaced, so what was hidden and is not named here shows again: said, not implied.
    const before = new Set((await client.trace(id, { limit: 1 })).hidden ?? []);
    const result = await client.hideTraceSteps(id, sequences);
    if (!Array.isArray(result.hidden)) fail('the server did not say which steps are hidden now: check with "sellat trace show".');
    const shownAgain = [...before].filter((sequence) => !result.hidden.includes(sequence));
    if (values.json) console.log(JSON.stringify({ ...result, shown_again: shownAgain }, null, 2));
    else {
      if (result.hidden.length) {
        console.log(`hidden    records ${result.hidden.join(', ')} — on the link they show as a hidden record: place and hash, no content.`);
        console.log('          Hiding is not erasing: the records stay in the chain.');
      } else console.log('hidden    none: the link shows every record.');
      if (shownAgain.length) console.log(`shown     records ${shownAgain.join(', ')} show again in full on the link: the list replaces the previous one.`);
    }
  } else if (action === 'evidence') {
    const id = traceIdFrom(rest[0]);
    const dir = values.dir ?? evidenceDir(id);
    if (!dir) fail('no evidence is kept here: SELLAT_EVIDENCE is off, there is no home directory, or that is not a trace id. --dir <folder> reads a folder.');
    const index = readIndex(dir, id);
    if (!index) fail(`${dir}/index.json cannot be read.`);
    if (values.step !== undefined && !/^\d{1,9}$/.test(values.step)) fail('--step takes a record position, as "trace show" numbers them.');
    if (!index.items.length) {
      if (values.json) console.log(JSON.stringify({ trace_id: id, dir, items: [] }, null, 2));
      else console.log(`evidence  none kept for this trace in ${plain(dir)}: steps keep it with --file or --evidence <field>=<path>.`);
      process.exit(values.step !== undefined ? 1 : 0);
    }
    const { rows, verdict } = await fetchAndCheck(client, id);
    const read = (hash) => readKept(dir, hash);
    const report = checkEvidence(index, rows.map((row) => ({ record: row?.record })), read);
    let code = verdict.integrity !== 'intact' || !report.ok ? 1 : 0;
    if (values.step !== undefined) {
      const sequence = Number(values.step);
      const wanted = values.field ? [values.field, `action_detail.${values.field}`] : null;
      const items = report.items.filter((item) => item.sequence === sequence && (!wanted || wanted.includes(item.field)));
      if (!items.length) fail(`no evidence is kept for step ${sequence}${values.field ? ` in ${values.field}` : ''}.`);
      if (values.out) {
        if (items.length > 1) fail(`step ${sequence} has ${items.length} files: choose one with --field (${items.map((item) => fieldName(item.field)).join(', ')}).`);
        const [item] = items;
        if (item.file !== 'ok') fail(`the file kept for step ${sequence} is ${item.file}: it cannot be given back as the step's evidence.`);
        if (verdict.integrity !== 'intact') fail('the chain does not hold: nothing was written.');
        if (item.step !== 'matches') fail(`step ${sequence} does not carry this file's hash (${item.step}): nothing was written.`);
        try {
          writeFileSync(values.out, read(item.sha256), { flag: 'wx' });
        } catch (error) {
          fail(error.code === 'EEXIST' ? `${values.out} already exists: nothing was written. Choose another --out.` : `could not write ${values.out}: ${error.code ?? error.message}`);
        }
        code = 0;
      }
      if (values.json) console.log(JSON.stringify({ trace_id: id, dir, chain: verdict.integrity, items, saved: values.out ?? null }, null, 2));
      else {
        printEvidence(report, dir, items);
        if (values.out) console.log(`saved     ${plain(values.out)}: the exact file whose SHA-256 step ${sequence} recorded`);
      }
    } else if (values.json) console.log(JSON.stringify({ trace_id: id, dir, chain: verdict.integrity, ...report }, null, 2));
    else {
      printEvidence(report, dir);
      const unlisted = unlistedFiles(dir, index);
      if (unlisted.length) console.log(`unlisted  ${unlisted.length} file(s) in ${plain(dir)}/files that no step names in index.json: kept, but tied to no step`);
      printVerdict(verdict, 'chain    ');
    }
    process.exit(code);
  } else if (action === 'pack') {
    const id = traceIdFrom(rest[0]);
    const dir = values.dir ?? evidenceDir(id);
    const { view, rows, verdict } = await fetchAndCheck(client, id);
    // A chain that does not hold is never packed as if it were evidence.
    if (verdict.integrity !== 'intact') {
      printVerdict(verdict, 'checked  ');
      fail('the chain does not hold: no pack was made.');
    }
    const { hidden, withhold } = withheldFrom(view);
    const traceJson = toExport(view, rows, withhold);
    const kept = dir ? readIndex(dir, id) : null;
    if (dir && !kept) fail(`${dir}/index.json cannot be read: no pack was made.`);
    // A step hidden on the link takes its evidence out of the pack with it.
    // Only items and receipts with a whole-number place go in, and none of a withheld place.
    // Local file names stay here: a pack is passed on, and a name can say more than its step does.
    const index = {
      format: 'sellat-trace-evidence/1',
      trace_id: kept?.trace_id ?? id,
      items: (kept?.items ?? [])
        .filter((item) => Number.isSafeInteger(item?.sequence) && !withhold.has(item.sequence))
        .map(({ sequence, field, sha256, size }) => ({ sequence, field, sha256, size })),
    };
    const read = (hash) => (dir ? readKept(dir, hash) : null);
    const receipts = readReceipts(id).records.filter((record) => Number.isSafeInteger(record?.sequence_number) && !withhold.has(record.sequence_number));
    // Checked before anything is written: a pack whose files contradict their steps is not made.
    const report = checkEvidence(index, readTraceFile(traceJson).entries, read);
    if (!report.ok) {
      if (values.json) console.log(JSON.stringify({ trace_id: id, saved: null, ...report }, null, 2));
      else printEvidence(report, dir);
      fail('the kept files do not all match their steps: no pack was made. "sellat trace evidence" shows which.');
    }
    const zip = packEvidence({ traceJson, index, read, receipts: receipts.length ? receipts.map((record) => jcs(record)).join('\n') + '\n' : null });
    const out = values.out ?? `sellat-trace-${id.slice(0, 8)}.zip`;
    try {
      writeFileSync(out, zip, { flag: 'wx' });
    } catch (error) {
      fail(error.code === 'EEXIST' ? `${out} already exists: no pack was written. Choose another --out.` : `could not write ${out}: ${error.code ?? error.message}`);
    }
    if (values.json) console.log(JSON.stringify({ trace_id: id, saved: out, bytes: zip.length, state: view.state, withheld: [...withhold], receipts: receipts.length, ...report }, null, 2));
    else {
      printTrace(view);
      console.log('');
      if (report.items.length) printEvidence(report, null);
      else console.log('evidence  none kept for this trace on this machine: the pack holds the record and its receipts only.');
      console.log('');
      console.log(`saved     ${plain(out)} (${zip.length} bytes): trace.json, ${new Set(index.items.map((item) => item.sha256)).size} evidence file(s), ${receipts.length} receipt(s), LEEME.txt`);
      if (withhold.size) console.log(`          steps ${[...withhold].join(', ')} as on the link: place and hash, no content, no evidence. --with-hidden keeps them, for you only.`);
      else if (hidden.size) console.log(`          with steps ${[...hidden].join(', ')} in full, though the link hides them: keep this file to yourself.`);
      if (view.state !== 'closed') console.log('          The trace is still open: "sellat trace end", then pack it again.');
      console.log(`          Anyone checks it without Sellat: npx -y sellat-verify trace ${plain(out)} --fetch`);
    }
    process.exit(0);
  } else if (action === 'verify') {
    const [path] = rest;
    if (!path) failUsage('trace verify needs a file: the trace.json of "sellat trace show --out" or of a shared link, a .jsonl of records, or a pack .zip.');
    if (rest.length > 1) failUsage('trace verify checks one file at a time.');
    let bytes;
    try {
      bytes = readFileSync(path);
    } catch (error) {
      failUsage(`could not open ${path}: ${error.code ?? error.message}`);
    }
    // A pack is a ZIP of the trace and its evidence; read, but not a pack, it is a failed check.
    let pack = null;
    if (looksLikeZip(bytes)) {
      try {
        pack = openPack(bytes);
      } catch (error) {
        fail(`${path} is not a Sellat Trace pack: ${error.message}`);
      }
    }
    const raw = pack ? pack.traceText : bytes.toString('utf8');
    let evidence = pack ? { index: pack.index, read: pack.read, where: null } : null;
    if (values.dir && pack) failUsage('a pack carries its own evidence: check it alone, or check its trace.json with --dir.');
    if (values.dir) {
      const index = existsSync(join(values.dir, 'index.json')) ? readIndex(values.dir) : null;
      if (!index) failUsage(`${values.dir}/index.json cannot be read: is that an evidence folder ("sellat trace evidence" names it)?`);
      evidence = { index, read: (hash) => readKept(values.dir, hash), where: values.dir };
    }
    let entries;
    try {
      ({ entries } = readTraceFile(raw));
    } catch (error) {
      // Read, but not a trace: that is a failed check, not a usage error.
      fail(`${path} is not a trace: ${error.message}`);
    }
    // The receipts of the trace the file says it is, when this machine has them. A file that names
    // another trace finds none, and the verdict says which trace it looked under.
    let carried = [];
    if (pack?.receipts) {
      try {
        carried = fromJsonl(pack.receipts);
      } catch {
        fail(`the receipts.jsonl of ${path} cannot be read.`);
      }
    }
    const verdict = withReceipts(verifyEntries(entries, signed), entries, entries[0]?.record?.session_id, carried);
    const report = evidence ? checkEvidence(evidence.index, entries, evidence.read) : null;
    if (values.json) console.log(JSON.stringify(report ? { ...verdict, evidence: report } : verdict, null, 2));
    else {
      printVerdict(verdict, 'checked  ');
      console.log('          (the chain and its signatures. For the date: npx sellat-verify trace <trace.json> --fetch)');
      if (report) {
        console.log('');
        printEvidence(report, evidence.where);
      }
    }
    // Evidence that contradicts its steps breaks the check, whatever the chain says.
    const code = verdictCode(verdict);
    process.exit(report && !report.ok && code !== 1 ? 1 : code);
  } else if (action === 'receipts') {
    const id = traceIdFrom(rest[0]);
    const path = receiptsPath(id);
    const kept = readReceipts(id);
    if (values.json) console.log(JSON.stringify({ trace_id: id, path, receipts: kept.records.length, unreadable_lines: kept.unreadable }, null, 2));
    else if (!path) console.log('receipts  none are kept: SELLAT_RECEIPTS is off, there is no home directory to keep them in, or that is not a trace id.');
    else {
      console.log(`receipts  ${kept.records.length} kept for this trace`);
      console.log(`file      ${path}`);
      if (kept.unreadable) console.log(`warning   ${kept.unreadable} line(s) of that file cannot be read: those receipts are lost.`);
      if (kept.records.length) console.log('          Each is a record signed by its recorder. Hand them over with: npx sellat-verify trace <trace.json> --fetch --receipts=<this file>');
      else console.log('          None yet: a receipt is kept when this machine starts, steps or ends a signed trace.');
    }
  } else {
    fail('trace needs: start | step | end | show | hide | evidence | pack | verify | receipts. See: sellat --help');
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
      if (group.trace) {
        console.log('\nThis is a trace. Anyone with this link sees every record: each step\'s type and details (an error message,');
        console.log('a tool\'s name), the agent\'s and the principal\'s ids, the file names — and can check the chain without an account.');
        console.log('Hide a step with "sellat trace hide <n>": its place and hash stay, its content does not show.');
      } else {
        console.log('\nAnyone with this link sees the group\'s name and each proof\'s name, and can check them without an account.');
      }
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
      // A free account's Sellat Trace allowance: steps in all, once. Absent on the Pro account.
      const steps = a.traces?.free_steps;
      if (steps) console.log(`trace     ${steps.remaining} of ${steps.limit} free steps left (one total per account: it does not renew)`);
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
  // The API could not be reached: said in one line, not a stack trace (second review, R10).
  if (error instanceof TypeError && /fetch/i.test(error.message)) {
    fail(`could not reach the Sellat API: ${error.cause?.code ?? error.cause?.message ?? error.message}`);
  }
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
    fail(`the Sellat API did not answer in time. Retry${stepKey ? ` this same command with --idempotency-key ${stepKey}` : ''}; a step sent again with its key is never written twice.`);
  }
  // A file named on the command line that cannot be read: one line, a usage error (third review).
  if (error?.code === 'ENOENT' || error?.code === 'EACCES' || error?.code === 'EISDIR') {
    failUsage(`cannot read ${error.path ?? 'the file'}: ${error.code}`);
  }
  throw error;
}
