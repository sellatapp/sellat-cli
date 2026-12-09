# sellat-cli

[![tests](https://github.com/skanthemore/sellat-cli/actions/workflows/tests.yml/badge.svg)](https://github.com/skanthemore/sellat-cli/actions/workflows/tests.yml)

Proof of existence from your terminal. **Zero dependencies.**

```console
$ sellat stamp contract.pdf --qualified
sha256    9f3c2a…  (computed locally — the file was not uploaded)
id        6f2c9b1e-0d1a-4b9f-8e7c-2a4d5b6c7d8e
name      contract.pdf
state     queued
hash      9f3c2a…
bitcoin   pending
qualified issued · <authority> · 2026-09-15T10:12:05.000Z
cert      https://sellat.app/certificate/3b1d…

Accepted. Anchored in minutes — track it with: sellat watch 6f2c9b1e-0d1a-4b9f-8e7c-2a4d5b6c7d8e
```

`sellat-cli` talks to the [SELLAT](https://sellat.app) API v2, which is
**hash-only by design**: your file is hashed locally with SHA-256, and what is
sent is that fingerprint with the file's name, size and type. The bytes never
leave your machine unless you ask for custody: `--store`, `original put`, or
a trace opened with `--store`, which says so before each upload.

What you get for one hash:

- **Polygon** — the hash joins a Merkle batch anchored on Polygon within
  minutes. A thousand hashes share one transaction, so this costs nothing.
- **Bitcoin** — every batch root is attested through OpenTimestamps too.
- **A qualified eIDAS seal** (`--qualified`, or `sellat seal <id>`) — an
  RFC 3161 timestamp signed by a qualified trust service provider on the
  EU trusted list. Under eIDAS art. 41.2 it carries the
  presumption of the accuracy of its date. This is the paid part: it spends
  a seal from your account (one welcome seal, then packs from
  [sellat.app/precios](https://sellat.app/precios)).
- **`proof.json`**, the certificate PDF and an evidence ZIP — all verifiable
  without SELLAT using [`sellat-verify`](https://github.com/skanthemore/sellat-verify).

The commands call the endpoints of the SELLAT API v2. Full reference:
<https://sellat.app/en/developers/docs> · OpenAPI 3.1:
<https://sellat.app/developers/openapi.json>

## Install

```console
$ npm install -g sellat-cli
$ export SELLAT_API_TOKEN=sellat_…   # create a key at https://sellat.app/dashboard#api-keys
```

Requires Node 18.11+. No other dependencies — the whole client is `fetch`
and `node:crypto`.

## Commands

```console
$ sellat stamp <file> [--name <name>] [--group <group>] [--note <text>] [--meta key=value]... [--qualified] [--store] [--wait]
$ sellat stamp --hash <sha256> [--name <name>] [--group <group>] [--note <text>] [--qualified]   # hash computed elsewhere
$ sellat status <id>                                         # state, anchors, seal, URLs
$ sellat watch <id> [--interval <seconds>]                   # poll until anchored
$ sellat seal <id>                                           # the qualified eIDAS seal
$ sellat list [--group <group>] [--limit <n>] [--cursor <c>]
$ sellat groups [--limit <n>] [--cursor <c>]                 # the account's groups, with their links
$ sellat link <group> [--off] [--lang es|en|de|fr]           # one public link for the whole group
$ sellat account                                             # seals left, custody, today's budget
$ sellat download <id> certificate|evidence|tsr|original [--out <path>] [--lang es|en|de|fr]
$ sellat original put <id> <file>                            # custody (this one sends the bytes)
$ sellat original delete <id>                                # end custody; the proof is untouched
```

- `--name` defaults to the file name; it is what the certificate and your
  dashboard show.
- `--group` files the proof under a group, created the first time. See
  [A whole job](#a-whole-job-one-group-one-link).
- `--note` adds one line of your own about the file (up to 200 characters),
  shown under its name in the dashboard and on the group's link. It is not
  part of the proof: stamp the same file again with another `--note` to
  change it.
- `--meta` attaches small key=value metadata (4 KB, stored with the proof,
  never published).
- `--wait` keeps polling until the batch is anchored and then prints the
  `proof.json` URL.
- `--json` prints the API's answer as is, for scripts.
- `SELLAT_API_URL` overrides the API base URL (useful for staging).

Submitting the same file twice returns the proof that already exists. A
retry with the same `Idempotency-Key` (see the library) never creates a
second proof or spends a second seal.

## As agent skills

Two [Agent Skills](https://agentskills.io) teach an AI agent (Claude Code,
Codex, Cursor, Gemini CLI, Copilot and other clients of the open standard)
how to use Sellat with this CLI:

- `skills/sellat/` — proofs of files and records, groups behind one link,
  verification; with an API key or, without an account, paying per call over
  x402. Served at https://sellat.app/skill.md.
- `skills/sellat-trace/` — Sellat Trace: a chained record of an agent's work,
  opened, filled step by step and closed. Served at
  https://sellat.app/sellat-trace/skill.md.

```console
$ npx skills add skanthemore/sellat-cli --skill sellat
$ npx skills add skanthemore/sellat-cli --skill sellat-trace
```

## As a library

```js
import { createClient } from 'sellat-cli';

const sellat = createClient({ token: process.env.SELLAT_API_TOKEN });
const proof = await sellat.create({ hash, name: 'contract.pdf', qualified: true });
// later
const now = await sellat.get(proof.id);      // state, anchors, bitcoin, qualified, urls
const pdf = await sellat.certificate(proof.id, { lang: 'en' });   // { bytes, fileName }
```

## Sealing logs (the dogfood example)

[`examples/seal-log.sh`](examples/seal-log.sh) rotates a log file and stamps
each archived copy — the pattern sellat.app runs against its own web server
logs every hour, in production, since May 2026.

```console
# hourly cron
SELLAT_API_TOKEN=... ./seal-log.sh /var/log/nginx/access.log /var/log/nginx/archive
```

Each archived hour gets its own proof, and every batch root is anchored on
Polygon and attested on Bitcoin: altering or quietly removing one archived
file later leaves a hash that no longer matches any proof. The same pattern
fits CI artifacts, database exports, invoices, or anything else you produce
on a schedule and may need to prove later.

## A whole job: one group, one link

One proof shows one moment. A job in several steps — an order, a report, an
agent's run — reads better as one thing: stamp each step with the same
`--group` and its own `--name`, and hand over one link at the end.

```console
$ sellat stamp order.json   --group "Order 1234" --name "1. Order received"
$ sellat stamp invoice.pdf  --group "Order 1234" --name "2. Invoice sent"
$ sellat stamp delivery.pdf --group "Order 1234" --name "3. Delivery confirmed"
$ sellat link "Order 1234"
group     Order 1234  (3 proofs)
link      https://sellat.app/en/e/…
```

Whoever opens the link, without an account, sees the steps in chronological
order, each one checked at that moment, with its certificate and evidence
package. A group is what the Sellat dashboard calls an evidence file
(*expediente*): the same object, so it shows there too.

- **Nothing is public until you run `sellat link`.** From then on, anyone
  with the URL sees the group's name and each step's name and note: put
  nothing in them you would not show. `--meta` is never shown. `sellat link <group>
  --off` pauses the link; nothing is deleted.
- **What it shows:** each record existed, exactly as it is, no later than its
  proven date, and has not changed. It does not show that the step it
  describes really happened, nor that the group is complete.
- **Order.** The link orders steps by the date of their anchor. A free
  account anchors every four hours, so steps stamped within the same slot
  share one proven date and their order is not proven. If the order matters,
  use a trace (below).
- A proof is in one group; stamping the same bytes again with another
  `--group` moves it.

## A job that must hold together: a trace

A group shows each step; it cannot show that none is missing, nor their order
within one anchoring slot. A **trace** can: each record carries the SHA-256 of
the one before it and is dated on a public network within minutes. From then
on no step can be changed, removed or reordered without it showing — a
rewritten trace would carry later dates — and `trace end` writes a close
record that commits to all of them. Without that close record, the end of a trace cannot be checked,
and every verifier says so.

```console
$ export SELLAT_TRACE_ID=$(sellat trace start "Report Q3 – ACME" --agent-version 1.4.0 --id-only)
$ sellat trace step --type tool_call --detail tool_name=crm_export --detail parameters_hash=<sha256>
$ sellat trace step --type decision --detail decision_type=generate --file report.pdf
$ sellat trace end
$ sellat trace show --out report-q3.json
checked   chain intact · closed (4 records)
          signed: 4 record(s) carry the signature of «https://sellat.app», each checked against the keys this CLI carries.
receipts  4 of 4 kept on this machine are the record at their place.
$ npx sellat-verify trace report-q3.json --fetch   # the chain, the signatures and the dates, without trusting Sellat
```

- The records follow the IETF Internet-Draft **Agent Audit Trail**
  (`draft-sharif-agent-audit-trail-09`): its fields, its `prev_hash` over
  RFC 8785 (JCS) JSON, its genesis and close records, and its signature:
  Sellat signs every record when it arrives (ES256, §6.2), as the draft asks
  of an independent recorder (§5.2). It is a draft, not a standard.
- **Receipts.** The answer to `trace start`, `trace step` and `trace end` is
  the signed record itself, and the CLI keeps each one in
  `~/.sellat/receipts/<trace-id>.jsonl` (readable by you only;
  `SELLAT_RECEIPTS_DIR` moves them, `SELLAT_RECEIPTS=off` keeps none). A
  record is kept only if it is one: of that trace, and — when the CLI carries
  its recorder's key — with a signature that verifies; otherwise it says so
  and keeps nothing. Whenever it reads the trace back (`trace end`, `trace
  show`, `trace verify`) it compares them with it, under the id you asked
  for: a trace shown later with another record at some place, or cut short,
  is `BROKEN … receipt`, exit 1. With none kept it says «none kept on this
  machine for trace …», so silence is never read as agreement; a line of the
  file that cannot be read is told, and does not hide the others. A signature
  shows who wrote a record; a receipt is what shows it was not written again
  afterwards. `sellat trace receipts` says where the file is; hand it to
  whoever must check the work (`npx sellat-verify trace trace.json --fetch
  --receipts=<file>`). It holds what each step said, hidden on the link or
  not: keep it as you keep the work.
- **When Sellat cannot sign** it writes nothing and answers
  `signing_unavailable`; the CLI sends the same request again by itself (up
  to four times, a few seconds apart, saying so on stderr). A step always
  carries an `Idempotency-Key` — yours, or one the CLI makes and names when
  it asks you to send the step again — so a request sent again is never a
  second record.
- `--type` is required: `tool_call`, `tool_response`, `decision`,
  `delegation`, `escalation` or `error`, each with the `--detail` keys the
  draft requires. Use `--detail-json` for numbers and booleans.
- `--file` hashes the file here and creates its own proof; its bytes are not
  sent (its hash, name, size and type are), and the hash goes into the
  record as `output_hash`.
- **Evidence: the bytes behind every hash, kept here.** A hash proves nothing
  unless someone can still show the bytes it was computed from. `--evidence
  <field>=<path>` hashes a file here, puts the hash in the step (a detail key
  such as `response_hash`, or the record's `input_hash` / `output_hash`) and
  keeps a copy in `~/.sellat/evidence/<trace-id>/` (`files/<sha256>` plus an
  `index.json` of which step and field each one backs); `-` reads standard
  input. Every `--file` is kept the same way. Nothing is sent: the step
  carries only the hash. `SELLAT_EVIDENCE_DIR` moves the folder,
  `SELLAT_EVIDENCE=off` or `--no-evidence` keeps nothing.

  ```console
  $ sellat trace step --type tool_response --detail tool_name=open_page \
      --detail parent_call_id=<record_id> --evidence response_hash=./sources/page-1.txt
  evidence  1 file(s) kept here, not sent: ~/.sellat/evidence/<trace-id>
  $ sellat trace evidence                        # every kept file, checked against its step
  $ sellat trace evidence --step 3 --out page.txt   # the exact file of one step, given back
  $ sellat trace pack --out report-q3.zip        # trace.json + kept files + receipts + LEEME
  $ npx sellat-verify trace report-q3.zip --fetch   # anyone, without Sellat
  ```

  `trace evidence` says which of the trace's content hashes have their file
  and which do not; `--out` gives back only a file its step records, and
  never over an existing file. `trace pack` writes the steps hidden on the
  link as the link does and leaves their files out (`--with-hidden` keeps
  them, for you only), leaves local file names out, and makes no pack when a
  kept file contradicts its step; **a pack carries the files themselves**, so
  share it only with who may read them. Send it as it was made: most tools
  that re-zip it add fields a pack does not accept. `trace verify <pack.zip>` (or `trace verify trace.json --dir
  <folder>`) checks every file against its step: one that is not the file its
  step recorded fails the check (exit 1). In a sandbox that does not last,
  make the pack before the session ends. The evidence shows which exact bytes
  each hash is of; not that a tool really answered them, nor that the
  agent's conclusions are right.
- **Keep the exact original.** A proof covers the bytes that were hashed; a
  log that keeps growing or a document edited later is no longer them.
  `trace start --store` keeps every step's original in Sellat's custody
  (encrypted, re-checked on download), `trace step --store` one step's. Without
  custody, seal a frozen copy and never touch it. A step on a trace that
  keeps originals says so before uploading; `--no-store` keeps one file
  local. The file is read once, so what is kept is exactly what was hashed.
  Exit code 3: the step was recorded but something asked for was not done —
  its original was not kept (run the same command again with the same
  `--idempotency-key` to finish it), or its file's qualified seal was not
  issued (`sellat seal <file id>` adds it later).
- Each record is anchored by its own proof within minutes, on every plan.
  `trace show` recomputes every hash on your machine and compares the head
  with the one the server states; `trace verify` does the same on a saved
  file. Both exit 1 when the chain is broken (`trace verify`: 0 closed, 4
  open, 1 broken or not a trace, 2 file not found or wrong usage, as in
  `sellat-verify trace`; `trace end` exits 1 if the trace read back is not
  closed, and 3 if it closed without the qualified seal it asked for). That
  shows the records are consistent, **not when they existed**: for the
  dates, save the trace with `--out trace.json` — it keeps
  every record's proof id, and writes the steps hidden on the link as the
  link does, place and hash only (`--with-hidden` keeps them in full, for
  you only) — and run
  [`sellat-verify trace`](https://github.com/skanthemore/sellat-verify),
  which reads the anchor from the chain.
- What the agent says about itself (`--agent-id`, `--principal-*`) is shown
  as declared: Sellat cannot check it. An email address is refused as an id:
  ids are public on the link and a record cannot be erased.
- The trace is a group, so `sellat link "<name>"` shares it. **Its link
  shows every record** — each step's type and details, the ids, the file
  names — not only names. `sellat trace hide 2 5` hides steps on the link:
  their place and hash stay and the chain still verifies; their content is
  not shown. The list replaces the previous one, and the command says which
  steps show again. Hiding is not erasing.
- Opening and closing are free. A free account records a fixed number of
  steps in all, once — it does not renew; `sellat account` shows what is
  left — and the API answers `402` when it is used up. Open traces can
  still be closed. The Pro account has no such total.
- `trace end --qualified` also seals the close record with the qualified
  eIDAS timestamp (RFC 3161). The close record commits to every record, so
  one seal covers the whole trace; it spends one seal of your account, and
  asking again returns the same seal. A trace closed without it can be
  sealed later the same way.

## What a stamp claims

A stamp proves that **these exact bytes existed no later than a moment in
time** — existence and integrity, not authorship or truth. The qualified
seal adds an EU-recognised attestation of that time. For the full claim
semantics and the portable proof format, see
[`sellat-verify`](https://github.com/skanthemore/sellat-verify).

## Upgrading from 0.1.x

0.1.x spoke the v1 endpoint (`/api/v1/stamp`), which is closed to keys
created from an account. 0.2 speaks v2: `--label` still works as an alias of
`--name`, `status` prints `state` instead of `status`, and the per-client
chain hash is gone — Merkle batching plus the Bitcoin attestation replace
it. Create a key from your dashboard; the old hand-made tokens do not work
on v2.

## About

Built by [SELLAT](https://sellat.app) — proof of existence for one file or a
million, on the same engine. MIT licensed. Issues and PRs welcome.
