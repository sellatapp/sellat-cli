---
name: sellat
description: Create independently verifiable proof that an exact file or record existed at a given time and has not changed since (proof of existence, timestamping, tamper-evident audit trail). Hashes locally with SHA-256 and sends the hash, never the file's bytes unless custody is asked for; anchors it on Polygon and Bitcoin, with an optional eIDAS qualified timestamp. Use when the user wants to timestamp, notarize, seal or protect a file, contract, photo, dataset, release or log; when an agent must leave evidence of its own outputs, decisions or execution logs; when a job in several steps should end as one verifiable file with a single link a person can open; when the user asks for Sellat Trace or for every step of an agent's work to be recorded as one chained record that shows none was removed or reordered; or when checking a file against an existing Sellat proof. Works with a Sellat API key or, without an account, paying per call over x402 (USDC on Base).
license: MIT
compatibility: Requires Node.js 18.11+ and network access to sellat.app. The pay-per-call route also needs the npm packages @x402/fetch, @x402/evm and viem at the versions pinned in scripts/package-lock.json, and a wallet with USDC on Base set up by the user.
metadata:
  author: sellat
  homepage: https://sellat.app/developers
  version: "1.2.1"
---

# Sellat: proof that exact data existed at a time

Sellat turns the SHA-256 of a file or record into a proof that anyone can
verify without trusting Sellat: the hash goes into a Merkle batch anchored on
Polygon within minutes and attested on Bitcoin (OpenTimestamps) hours later.
An optional qualified eIDAS timestamp (RFC 3161) can be added to a proof.

## What a proof shows, and what it does not

Say this accurately to the user; never overstate it.

- It shows that **these exact bytes existed no later than the anchored time**
  and **have not changed since**: one different byte and verification fails.
- It does **not** show who wrote the file, that an action described in a log
  really happened, that a record is complete, or that its content is true.
- It is not a notary act and does not by itself make anyone "compliant".
  With the qualified timestamp, EU law presumes the accuracy of the date and
  the integrity of the data (eIDAS art. 41.2); say no more than that.

## Ground rules

1. **The file stays local.** Its bytes never travel; what is sent is its
   SHA-256, its name, its size and its type. Never upload the file unless the
   user explicitly asks for custody: `--store` on the command, or a trace
   they asked to open with `--store`.
2. **The qualified timestamp costs money.** Add it only when the user asks for
   it, or when the date must hold up before a third party and the user agrees.
3. **Never create, fund or move a wallet yourself.** The pay-per-call route
   uses a wallet the user set up for this purpose, with a spend cap.
4. Same bytes twice return the existing proof; it is not charged again.
5. **A link is public.** `sellat link` publishes a group's name and the name
   of each of its proofs to anyone who has the URL. For a **trace** it
   publishes every record: each step's type and `--detail` (an error
   message, a tool's name), the agent's and the principal's ids, the file
   names. Run it only when the user asked for a link or agreed to share, and
   never put in a `--name`, a `--group`, a `--note` or a `--detail` anything
   the user would not show: no personal data, no secrets, no content — a
   hash of it instead. A record cannot be erased afterwards, only hidden.
6. **A proof is worth only as much as the exact original.** It covers the
   bytes that were hashed, nothing else: whoever checks it later needs those
   same bytes. Never delete or change a file after sealing it, and tell the
   user where it is. See «Keep the exact original» below.
7. **«Sellat Trace» means a trace.** When the user names Sellat Trace, asks
   for a trace, or asks you to record every step of the work, open a trace
   («A job that must hold together: a trace», below): start it, add one step
   per action, close it. Never answer that request with a group of separate
   proofs — a group cannot show that no step is missing.

## Keep the exact original

Some evidence stops being the same the moment after it is sealed: a log
keeps growing, a document gets edited again, an export is regenerated. The
proof still shows that *those* bytes existed — but if nobody kept them, it
shows nothing anyone can open. Before you seal something that will keep
changing, **tell the user this in one or two plain sentences** and let them
choose:

- **Custody in Sellat** (`--store`): the exact original is kept, encrypted,
  next to its proof, and checked against it on every download. It is the
  one case where the file leaves the machine, so it needs the user's yes.
  The free account includes storage; `sellat account` shows how much is left.
- **No custody: then you guarantee the proof.** Copy the file as it is at
  that moment to a frozen copy with a clear name (for a log:
  `run-2026-12-02T08-00Z.log`), seal **that copy**, never modify it, and tell
  the user where it is kept and that it must be kept as is. Never seal a file
  that something else is still writing to.

If the user declines both, seal anyway only if they understand that the
proof will not be checkable once the file changes, and say so in your reply.

## Route A: with a Sellat account (API key)

The user creates a key at https://sellat.app/keys and exports it as
`SELLAT_API_TOKEN`. Free accounts get a daily allowance of proofs; qualified
timestamps are bought on the account.

```bash
npx -y sellat-cli stamp ./contract.pdf --wait          # proof; prints the proof.json URL when anchored
npx -y sellat-cli stamp --hash <sha256> --name run-42  # hash computed elsewhere
npx -y sellat-cli status <id>                          # state, anchors, seal, URLs
npx -y sellat-cli seal <id>                            # qualified eIDAS timestamp (paid)
npx -y sellat-cli download <id> evidence --out ./      # ZIP: certificate, proof.json, .ots, how to verify
npx -y sellat-cli account                              # today's allowance, timestamps left
npx -y sellat-cli stamp ./step.pdf --group "Order 1234" --name "2. Invoice sent"   # one step of a job
npx -y sellat-cli link "Order 1234"                    # one public link for the whole job
```

Add `--json` to any command for machine-readable output. Another Sellat
server (a staging one, say) is `SELLAT_API_URL=https://<host>`; the same
host serves its own API reference at `/developers/openapi.json`.

## Route B: no account, pay per call (x402)

For an agent with its own wallet: each call is paid in USDC on Base with the
x402 protocol. No sign-up, no API key. Current prices, networks and the terms
that a payment accepts are always at `GET https://sellat.app/api/v2/x402`;
read them there, do not assume them.

```bash
npm ci --prefix scripts --ignore-scripts     # once: pinned @x402/fetch, @x402/evm, viem
export SELLAT_WALLET_KEY=0x…                  # set by the user, never printed or logged
node scripts/x402-stamp.mjs proof ./agent-run.jsonl --dry-run   # shows the offer; no wallet, pays nothing
node scripts/x402-stamp.mjs proof ./agent-run.jsonl             # pays one proof
node scripts/x402-stamp.mjs seal <proof-id>                      # pays one qualified timestamp
```

The script hashes locally, reads the live price, refuses to pay above
`--max-usd` (defaults: 0.05 for a proof, 1.00 for a timestamp), and prints
the API's answer. The **first proof of a wallet returns a read-only API key
once**: keep it, then use Route A's read commands with it
(`SELLAT_API_TOKEN=<that key> npx -y sellat-cli status <id>`). A failed call
is not charged: the payment settles only after the work is done.

What the script may do, and nothing else: read the file it hashes; read
`SELLAT_WALLET_KEY` (only when paying, never printed) and `SELLAT_API_URL`
(only `https://sellat.app`, `https://staging.sellat.app` or localhost);
make HTTPS requests to that host, with redirects refused. It pays only an
offer on Base, in USDC, to the `pay_to` address of the published price list.
It never installs packages: the dependencies are pinned in
`scripts/package-lock.json` and none has install scripts. Use a wallet
funded only for this, with a small balance.

## A whole job: one group, one link

One proof shows one moment. When a job has several steps and a person will
have to review it afterwards (an order, a report with its sources, a task you
were delegated), file every step under one **group** and hand over one link.
This needs Route A (an API key): a wallet that pays per call has no groups.
If the user asked for **Sellat Trace** or for every step to be recorded, stop
here and use a trace (next section) instead.

1. **Choose the group's name once**, at the start, and reuse it exactly:
   something the user would recognise, such as `Order 1234` or
   `Report Q3 – ACME`. The group is created by its first proof; there is
   nothing to set up and no id to keep.
2. **Stamp each step when it happens**, with the same `--group` and a
   `--name` that says what the step is, numbered so the order reads at a
   glance:

   ```bash
   npx -y sellat-cli stamp ./brief.md      --group "Report Q3 – ACME" --name "1. Brief received"
   npx -y sellat-cli stamp ./sources.json  --group "Report Q3 – ACME" --name "2. Sources gathered"
   npx -y sellat-cli stamp ./report.pdf    --group "Report Q3 – ACME" --name "3. Report delivered"
   ```

   Stamp the file that is the evidence of the step: what you received, what
   you produced, the receipt a third party gave you. Do not stamp a sentence
   saying that you did something; it proves only that the sentence existed.

   When the name is not enough for a person to understand the step, add one
   line with `--note "Sent to the client by email on request"` (up to 200
   characters). The note is your own words: it is shown under the name,
   labelled as the owner's note, and is **not** part of the proof. Never
   present it as something the proof confirms.
3. **Close the job with the link**, once the user wants it shared (rule 5):

   ```bash
   npx -y sellat-cli link "Report Q3 – ACME"            # prints the URL
   npx -y sellat-cli link "Report Q3 – ACME" --off      # pauses it; nothing is deleted
   ```

   Whoever opens the URL, without an account, sees the steps in
   chronological order, each one checked at that moment, and can download
   the certificate and the evidence package of each. Give the user the URL
   and tell them it is public for anyone who has it.

Be accurate about what the file shows:

- Each record existed, exactly as it is, no later than its proven date, and
  has not changed. It does **not** show that the step really happened, that
  nothing was left out, or that the content is true. Say "the file shows the
  invoice existed on that date", never "the file proves I sent the invoice".
- **Order.** The link orders steps by the date of their anchor. A free
  account anchors every four hours, so steps stamped within the same slot
  share one proven date and their order is not proven. When the order
  matters, write the SHA-256 of the previous step's file inside the next
  step's file before stamping it: then the later one cannot have existed
  first.
- A proof is in one group. Stamping the same bytes again with another
  `--group` moves it there.

`npx -y sellat-cli groups` lists the account's groups and their links;
`npx -y sellat-cli list --group "Report Q3 – ACME"` lists one group's proofs.

## A job that must hold together: a trace

Use a trace instead of a group when the person reviewing the job must be able
to tell that **no recorded step was removed or reordered** — work you were
delegated for a client, an audit, anything someone may dispute. The order is
the order in which Sellat received the steps, and only a closed trace shows
that none is missing at the end. Each record
carries the SHA-256 of the one before it, and the close record commits to all
of them. Needs Route A (an API key).

In short — the whole life of a trace (details below; the same over HTTP in
«Without the CLI»):

```bash
export SELLAT_TRACE_ID=$(npx -y sellat-cli trace start "Report Q3 – ACME · trace" --agent-version 1.0.0 --id-only)
npx -y sellat-cli trace step --type decision --detail decision_type=generate --file ./report.pdf --idempotency-key step-1
npx -y sellat-cli trace end
npx -y sellat-cli trace show --out trace.json        # the file a third party checks
npx -y sellat-verify trace trace.json --fetch        # chain + every record's date, without Sellat
```

`sellat-verify trace` also reads the saved answer of `GET /traces/{id}`
(the whole trace). Records wait a few minutes for their batch: until then it
says «not anchored yet»; run it again.

1. **Open it once**, at the start, and keep its id:

   ```bash
   export SELLAT_TRACE_ID=$(npx -y sellat-cli trace start "Report Q3 – ACME · trace" --agent-version <your version> --id-only)
   ```

   The name must be new: a trace never reuses an existing group's name.
   `--agent-version` is required: your real version in semver, or the
   version of the script or workflow you are running — never a made-up one;
   ask the user if you do not know it. A chat assistant with no version of
   its own uses the version of the task: `1.0.0` the first time the user
   asks for this job, raised when the job's instructions change — and says
   so to the user. Add
   `--agent-id urn:agent:<something stable>` if you have a stable name. Never
   invent a principal: leave `--principal-*` out unless the user gave you
   one, and never use an email address as an id (it is refused: ids are
   public on the link and cannot be erased).
   Ask the user before opening it whether every step's original should be
   kept in custody (rule 6); if yes, add `--store` here once, and every
   `trace step --file` uploads its file after recording the step. When you
   continue a trace someone else opened, `trace show` says whether it keeps
   originals; `--no-store` on a step keeps that one file local.
2. **Record each step when it happens**, with the type that matches what you
   did. `--type` is required and must be true:

   | You… | `--type` | required `--detail` |
   |---|---|---|
   | called a tool or API | `tool_call` | `tool_name`, `parameters_hash` |
   | got its answer | `tool_response` | `tool_name`, `response_hash`, `parent_call_id` |
   | decided or produced something | `decision` | `decision_type` |
   | handed work to another agent | `delegation` | `delegate_agent_id`, `delegate_trust_level`, `task_description_hash` |
   | asked a human | `escalation` | `escalation_reason`, `escalation_target` |
   | hit an error | `error` | `error_code`, `error_message`, `error_category`, `recoverable` (use `--detail-json`) |

   ```bash
   npx -y sellat-cli trace step --type decision --detail decision_type=generate --file ./report.pdf --idempotency-key step-3
   ```

   `--file` hashes the file locally and creates its own proof; its bytes do
   not travel — unless the trace keeps originals, or you add `--store` to
   this step with the user's yes. On a trace you did not open, run
   `trace show` first: it says whether the trace keeps originals, and if it
   does and the user has not agreed to that, add `--no-store`. Exit code 3
   means the step was recorded but something asked for was not done: the
   original was not kept (run the same command again with the same
   `--idempotency-key`, which finishes the upload without recording the
   step twice), or the file's qualified seal was not issued (tell the user;
   `sellat seal <file id>` adds it later). Tell the user either way. Without custody, `--file` must point at
   a frozen copy (rule 6). Hashes in `--detail` are SHA-256 of what you sent or received,
   never the content itself. Use `--idempotency-key` so a retry does not
   write the step twice. A denial or an escalation must be recorded
   **before** acting, with `--phase pre_execution` — and only if that is
   really when you record it.

   A free account records a fixed number of steps in all, once; it does not
   renew (`npx -y sellat-cli account` shows what is left). When a step is
   refused because the allowance is used up, nothing was recorded: say so
   to the user, close the trace so what exists stays complete, and do not
   go on as if the rest were recorded.
3. **Close it** when the job is done. Without the close record nobody can
   tell whether steps are missing at the end, and every verifier says so:

   ```bash
   npx -y sellat-cli trace end
   ```

   Add `--qualified` only when the user asks for it, or when the date must
   hold up before a third party and the user agrees (rule 2): it seals the
   close record, and so the whole trace, with one qualified timestamp, and
   spends one seal of the account.

4. **Hide what should not be read** before sharing:
   `npx -y sellat-cli trace hide 2 5` hides steps 2 and 5 on the link (the
   whole set each time, so name every step that must stay hidden: the
   command says which ones show again; `--none` shows all again). A hidden
   step keeps its place and its hash, so the chain still verifies; its
   content is not shown. The first record and the close record cannot be
   hidden.
5. **Share it** only if the user wants it shared (rule 5): a trace is a group,
   so `npx -y sellat-cli link "Report Q3 – ACME"` gives its URL. To check it
   without trusting Sellat: `npx -y sellat-cli trace show --out trace.json`
   (hidden steps are written as on the link: place and hash; never pass on a
   file saved with `--with-hidden`), then
   `npx -y sellat-verify trace trace.json --fetch`, which recomputes the
   chain and dates every record from the public network (exit 0 verified;
   4 intact but open, not dated yet, or a record anchored long after the
   time it states; 3 no node reachable; 1 failed). `trace verify` alone
   checks the chain, not the dates. `trace end` exits 3 when the trace
   closed but its qualified seal was not issued: tell the user.

Be accurate: the trace shows what you **recorded**, in that order, and when
each record existed at the latest — each is anchored within minutes, so a
version rewritten later would carry later dates. Records are not signed: do
not say that nobody can change them, say that a change would show in the
dates. It does not show that what you recorded is true, or that you
recorded everything you did. The records follow the IETF draft «Agent
Audit Trail»; never call the trace «compliant» or «certified» to it.

### Without the CLI: the same trace over HTTP

When you cannot run `npx`, call the API directly (base
`https://sellat.app/api/v2`, header `Authorization: Bearer $SELLAT_API_TOKEN`):

```bash
# open: the answer's "id" is the trace
curl -s $BASE/traces -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name": "Report Q3 – ACME · trace", "agent_version": "1.0.0"}'
# one step; with a file, send its hash ("file": {"hash", "name"}), never its bytes
curl -s $BASE/traces/$ID/steps -H "$AUTH" -H "Content-Type: application/json" \
  -H "Idempotency-Key: step-1" \
  -d '{"action_type": "decision", "action_detail": {"decision_type": "generate_report"},
       "file": {"hash": "<sha256 of the report>", "name": "report.pdf"}}'
# close, then read every record back with the verdict
curl -s -X POST $BASE/traces/$ID/close -H "$AUTH"
curl -s "$BASE/traces/$ID?limit=500" -H "$AUTH"
```

To check what you read, without trusting the answer: each `record` is
already in canonical form (RFC 8785); the SHA-256 of its UTF-8 bytes is its
`record_sha256` and the next record's `prev_hash`. The close record's
`session_hash` is the SHA-256 of every earlier `record_sha256` **as raw
32-byte digests**, concatenated in order (not their hex text), and its
`record_count` counts every record, itself included. Every field, status and
limit is in `/developers/openapi.json`.

## Sealing an agent's own records

For a long run with many small events (tool calls, decisions), a group of
hundreds of proofs helps nobody. Seal the hash of the record, not each event:

1. Write the run's log as you normally would (JSONL is fine), each entry
   carrying the SHA-256 of the previous one.
2. At the end of the task, or every N minutes, seal the hash of the last entry.
3. Keep the log and the proof together. Anyone can later recompute the chain
   and check the proof; altering, removing or reordering an earlier entry
   breaks it.

The log stays on your side; Sellat only sees the hash. The two fit together:
file that sealed log as one step of the job's group.

## Verifying a proof

Verification needs neither Sellat nor an account. See
[references/VERIFY.md](references/VERIFY.md) for the commands (browser,
`sellat-verify`, OpenSSL for the qualified timestamp, OpenTimestamps for
Bitcoin).

## Links

- Developers: https://sellat.app/developers
- API reference: https://sellat.app/en/developers/docs
- OpenAPI: https://sellat.app/developers/openapi.json
- Pay per call (x402) price list: https://sellat.app/api/v2/x402
- Verifier: https://github.com/skanthemore/sellat-verify
