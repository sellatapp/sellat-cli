---
name: sellat-trace
description: Sellat Trace — a chained, verifiable record of an AI agent's work. The agent opens a record, adds one step per action (tool calls, answers, decisions, delegations, errors), and closes it; each step carries the SHA-256 of the one before, is anchored on a public network (Polygon) within minutes, and the closed record shows that no step was removed or reordered. Anyone checks it without trusting Sellat. Use when the user asks for Sellat Trace, or names this skill. Needs a Sellat API key. For one file, or a group of separate proofs with one link, use the `sellat` skill instead.
license: MIT
compatibility: Requires Node.js 18.11+, network access to sellat.app and a Sellat API key (SELLAT_API_TOKEN). Without npx, the same over HTTP (section «Without the CLI»).
metadata:
  author: sellat
  homepage: https://sellat.app/sellat-trace
  version: "1.4.1"
---

# Sellat Trace: a verifiable record of an agent's work

## In short — do exactly this

1. **Open the record before you search, read or call anything:**
   `npx -y sellat-cli trace start "<name>" --agent-version <version> --id-only`.
2. **After each action, before the next one, record one step.** A search:
   `tool_call` with `tool_name=web_search` and the `query`. A page you open:
   `tool_call` with `tool_name`, `title` and `url`. What it said:
   `tool_response` with a one-sentence `summary`. Public sources go in clear.
   **Back every hash with its bytes:** save what you read or wrote to a file
   and pass it as `--evidence response_hash=<that file>` (any hash key works):
   the CLI hashes it, puts the hash in the step and keeps the exact file on
   this machine. A hash nobody can show the bytes of proves nothing.
3. **Your conclusion:** a `decision` with `decision_type=verdict` and a
   one-sentence `summary`.
4. **Close it** (`trace end`) and give the user the link
   (`npx -y sellat-cli link "<name>"`).
5. **Private things only as a hash:** personal data, secrets, a client's
   documents — their SHA-256, never the text.
6. **If you can only reach Sellat after the work is done, tell the user:**
   the record then shows when you wrote it, not when you worked.
7. **Tell the user where the receipts are**
   (`npx -y sellat-cli trace receipts`): the records Sellat signed, kept on
   this machine as you worked.
8. **Make the pack:** `npx -y sellat-cli trace pack` — one ZIP with the
   record, every kept file and the receipts, checkable without Sellat. Tell
   the user where it is. In an environment that does not last (a cloud
   sandbox), hand it over **before** the session ends: the kept files die
   with the machine.
9. **When the user asks for the proof of a step,** get it back:
   `npx -y sellat-cli trace evidence --step <n> --out <file>` gives the exact
   file and checks it against the step.

**No terminal, no `npx`?** Go straight to «Without the CLI», below: the same
job over HTTP, whole, to copy. The rest of this file is the detail of each
point.

A Sellat Trace record is a chain of steps. Each step is a JSON record (IETF
draft «Agent Audit Trail») that carries the SHA-256 of the step before it;
each is signed by Sellat when it arrives and anchored on Polygon in Sellat's
five-minute batch; the close record commits to all of them. A third party
checks the chain, every signature and every step's date with
`sellat-verify`, without an account and without trusting Sellat.

Sellat Trace and the `sellat` skill are two different things: the `sellat`
skill makes one proof of a file, or a group of separate proofs behind one
link. When the user asks for **Sellat Trace**, it is this skill: open a
record, add the steps, close it — never a group of separate proofs, which
cannot show that no step is missing.

## Ground rules

1. **Files stay local.** A step with `--file` sends the file's SHA-256, its
   name, its size and its type, never its bytes — unless the user asked for
   custody (`--store` on the record or on the step).
2. **The qualified timestamp costs money.** `trace end --qualified` only when
   the user asks for it, or when the date must hold up before a third party
   and the user agrees.
3. **A link is public, and a record cannot be erased.** The link publishes
   every visible step: its type and `--detail` (an error message, a tool's
   name), the agent's and the principal's ids, the file names. Share only
   when the user asked or agreed. **What is already public goes in clear**:
   the title and URL of a public web page you opened, the name of a public
   dataset or law — that is what lets a reader follow the work. **What is
   private goes only as a hash**: personal data, secrets, a client's
   documents or messages, anything behind a login. When unsure, hash it. A
   step can be hidden later, never erased.
4. **A step is worth only as much as the exact original.** A hash covers
   the bytes that were hashed, and shows nothing without them. So every hash
   you record is backed by its bytes: `--file` and `--evidence
   <field>=<file>` copy them, as they are hashed, to this machine's evidence
   folder (`~/.sellat/evidence/<trace-id>/`); that copy is the frozen
   original. Never delete it, never set `SELLAT_EVIDENCE=off` or pass
   `--no-evidence` unless the user asks. For what must survive this machine,
   the user chooses custody (`--store`) or keeps the pack (`trace pack`).
   Before recording something that keeps changing (a growing log), say so
   in one or two plain sentences: the step covers it as it was then.
5. **Record as you go, never at the end.** Open the record before you
   search, read or call anything — the record starts when the work starts.
   Then, after each action — a search, a page you open, a tool
   you call, a decision — record it right away, before you start the next
   one. Sellat stamps every step with the time it receives it (you cannot
   send a time), so the times are the story of the work: steps sent in one
   burst at the end read as a summary written afterwards, not as a record of
   the work, and anyone can see it. If you can only reach the API at the end
   of your turn, say so to the user instead of presenting the record as a
   step-by-step one.
6. **Say only what the record shows**: the last paragraph of «The record,
   step by step» says what that is.

## Set up

The user creates a key at https://sellat.app/keys and exports it as
`SELLAT_API_TOKEN`. A free account has a fixed number of steps in all, once;
`npx -y sellat-cli account` shows what is left. Another Sellat server (a
staging one, say) is `SELLAT_API_URL=https://<host>`.

## The record, step by step

Use it when the person reviewing the job must be able
to tell that **no recorded step was removed or reordered** — work you were
delegated for a client, an audit, anything someone may dispute. The order is
the order in which Sellat received the steps, and only a closed trace shows
that none is missing at the end. Each record
carries the SHA-256 of the one before it, and the close record commits to all
of them. Needs an API key (see «Set up»).

In short — the whole life of a trace (details below; the same over HTTP in
«Without the CLI»):

```bash
export SELLAT_TRACE_ID=$(npx -y sellat-cli trace start "Report Q3 – ACME · trace" --agent-version 1.0.0 --id-only)
npx -y sellat-cli trace step --type decision --detail decision_type=generate --file ./report.pdf --idempotency-key step-1
npx -y sellat-cli trace end
npx -y sellat-cli trace pack --out report-q3.zip     # record + kept files + receipts
npx -y sellat-verify trace report-q3.zip --fetch     # chain, dates and every file, without Sellat
```

`sellat-verify trace` also reads the saved answer of `GET /traces/{id}`
(the whole trace). Records wait a few minutes for their batch: until then it
says «not anchored yet»; run it again.

1. **Open it once**, before your first action, and keep its id:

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
   kept in custody (rule 4); if yes, add `--store` here once, and every
   `trace step --file` uploads its file after recording the step. When you
   continue a trace someone else opened, `trace show` says whether it keeps
   originals; `--no-store` on a step keeps that one file local.
2. **Record each step when it happens** (rule 5): one action, one step,
   sent before the next action — if you checked five sources, that is at
   least five steps, each at its own time. Use the type that matches what
   you did. `--type` is required and must be true:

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

   **Research, the most common case.** Every source is a call and its
   answer; only the conclusion is a decision. For each search or page:

   ```bash
   # 1. the moment you open it: a tool_call, with the public title and URL (rule 3)
   npx -y sellat-cli trace step --type tool_call --json --idempotency-key src-1 \
     --detail tool_name=open_page --detail parameters_hash=<sha256 of the URL> \
     --detail "title=Cars and vans – Climate Action" \
     --detail url=https://climate.ec.europa.eu/eu-action/transport-decarbonisation/road-transport/cars-and-vans_en
   # 2. what it said, in one sentence: a tool_response; parent_call_id is
   #    record.record_id from step 1's --json answer. Save the text you read
   #    first: --evidence hashes it and keeps it, so the hash can be shown
   npx -y sellat-cli trace step --type tool_response --idempotency-key src-1-read \
     --detail tool_name=open_page --evidence response_hash=./sources/src-1.txt \
     --detail parent_call_id=<record_id of step 1> \
     --detail "summary=Regulation (EU) 2023/851 sets a 100 % CO2 cut for new cars from 2035"
   ```

   `--evidence <field>=-` reads standard input instead of a file (for a
   `parameters_hash`: `printf %s "<the URL>" | npx -y sellat-cli trace step …
   --evidence parameters_hash=-`). `input_hash` and `output_hash` can be
   backed the same way.

   A web search is the same pair with `tool_name=web_search` and the query
   as `query=`. After the last source, one `decision` with
   `decision_type=verdict` and the conclusion in `summary=`. Five sources
   checked means ten steps plus the verdict, each sent when it happened.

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
   a frozen copy (rule 4): the CLI keeps it in the evidence folder. Hashes are
   SHA-256 of what you sent or received, never the content itself — give the
   content to `--evidence`, which keeps it here and sends only the hash. Use `--idempotency-key` so a retry does not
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
5. **Share it** only if the user wants it shared (rule 3): a trace is a group,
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
each record existed at the latest. Each record is signed by Sellat when it
arrives and anchored within minutes: nobody can change one without Sellat's
key, and a version written again later — even by Sellat — would carry later
dates and would not match the receipts kept. So do not say that a record
cannot be changed: say that a change would show — in its signature, in the
receipts or in the dates. It does not show that what you recorded is true,
or that you recorded everything you did. The records follow the IETF draft «Agent
Audit Trail»; never call the trace «compliant» or «certified» to it.

### Receipts, and a step that is refused

Sellat signs every record when it arrives, and the answer to each call is
that signed record: a **receipt**. The CLI keeps them by itself, one file per
record of work (`~/.sellat/receipts/<trace-id>.jsonl`), and compares them
with the record each time it reads it back. They are what lets the user show,
later, that the record was not written again after the fact — so:

- when you finish, run `npx -y sellat-cli trace receipts` and tell the user
  where the file is, and that it holds what every step said (hidden on the
  link or not): it is kept like the work itself, and is never deleted;
- never set `SELLAT_RECEIPTS=off` unless the user asks.

When Sellat cannot sign for a moment it records **nothing** and answers
`signing_unavailable`. The CLI waits a few seconds and sends the same step
again by itself. If it still gives up, the step is not in the record: send
that same step again before going on — never skip it, and never write it
down later as if it had been recorded then.

### The evidence: the bytes behind every hash

A step carries hashes; the evidence is the exact bytes they were computed
from, kept on this machine as you work — never sent unless the user chose
custody. It turns «the agent says» into «here are the documents it used,
and each one is the one it recorded».

- `npx -y sellat-cli trace evidence` lists what is kept for the trace, checks
  every file against its step and says which hashes have no file;
  `--step <n> --out <file>` gives back one step's exact file (`--field
  <key>` when a step has several).
- `npx -y sellat-cli trace pack [--out <file.zip>]`: `trace.json`, every kept
  file, the receipts and a LEEME in one ZIP. Anyone checks it without Sellat:
  `npx -y sellat-verify trace <file.zip> --fetch` — the chain, the signatures,
  the dates and every file against its step. A step hidden on the link is
  written as on the link, and its file stays out of the pack.
- **A pack carries the files themselves.** Share it only with someone who
  may read them; hide a step first (rule 3) to keep its file out.
- In a chat with no disk (Claude or ChatGPT through the connector) there is
  no evidence folder: say so, and the user keeps the documents or uses
  custody.

Say exactly what it adds: the evidence shows which exact bytes each hash is
of. It does not show that a tool really answered those bytes, nor that your
conclusions are right.

### Without the CLI: the same trace over HTTP

When you cannot run `npx`, call the API directly. This is a whole research
job — a search, what it returned, the verdict — to copy and fill in; the
ground rules above apply the same (open first, one step per action as it
happens, public sources in clear, private things only as a hash).

```bash
BASE=https://sellat.app/api/v2
AUTH="Authorization: Bearer $SELLAT_API_TOKEN"
JSON="Content-Type: application/json"
sha() { printf %s "$1" | sha256sum | cut -d' ' -f1; }   # SHA-256 of a text: 64 lowercase hex characters

# 1. Open it BEFORE your first action. In the answer, "id" is the trace ($ID)
#    and "group_id" is what its link hangs from ($GROUP_ID).
#    agent_version: your real version (step 1 above has the rule for a chat
#    assistant); agent_id: only if you have a stable name, as a URI.
curl -s $BASE/traces -H "$AUTH" -H "$JSON" \
  -d '{"name": "Fact check: <the question>", "agent_version": "<your version>", "agent_id": "urn:agent:<your name>"}'

# 2. A search, the moment you send it: a tool_call. Its required keys are
#    tool_name and parameters_hash (the SHA-256 of what you sent: the query).
#    Keep "record.record_id" from the answer: the next step names it ($CALL_ID).
Q='EU ban new petrol cars 2035 regulation'
curl -s $BASE/traces/$ID/steps -H "$AUTH" -H "$JSON" -H "Idempotency-Key: src-1" \
  -d "{\"action_type\": \"tool_call\", \"action_detail\": {\"tool_name\": \"web_search\", \"parameters_hash\": \"$(sha "$Q")\", \"query\": \"$Q\"}}"

# 3. What came back: a tool_response. Required: tool_name, response_hash (the
#    SHA-256 of the exact text you got — save it to a file first, hash the
#    file) and parent_call_id (the record_id from step 2).
curl -s $BASE/traces/$ID/steps -H "$AUTH" -H "$JSON" -H "Idempotency-Key: src-1-read" \
  -d "{\"action_type\": \"tool_response\", \"action_detail\": {\"tool_name\": \"web_search\", \"response_hash\": \"$(sha256sum < results-1.txt | cut -d' ' -f1)\", \"parent_call_id\": \"$CALL_ID\", \"summary\": \"One sentence on what it returned.\"}}"

# A page you open is the same pair with tool_name "open_page":
# parameters_hash = sha "$URL", plus the public "title" and "url" in the
# tool_call, so a reader can open the source you read.
# Something that failed (no results, a page that did not load) is a step too:
# add "outcome": "failure" beside action_type.

# 4. Your conclusion: one decision. Required: decision_type.
curl -s $BASE/traces/$ID/steps -H "$AUTH" -H "$JSON" -H "Idempotency-Key: verdict" \
  -d '{"action_type": "decision", "action_detail": {"decision_type": "verdict", "summary": "One sentence with the conclusion."}}'

# 5. Close it. Only if the user asked for a link: switch it on (the answer's
#    "url"). Then read every record back, with Sellat's verdict on the chain.
curl -s -X POST $BASE/traces/$ID/close -H "$AUTH"
curl -s -X POST $BASE/groups/$GROUP_ID/link -H "$AUTH"
curl -s "$BASE/traces/$ID?limit=500" -H "$AUTH"
```

A step about a file you produced carries the file's hash beside
`action_detail`, never its bytes: `"file": {"hash": "<sha256 of the file>",
"name": "report.pdf"}`.

When a step is refused (`400`), the answer's `message` names the key, says
what belongs in it and ends with a valid `action_detail` for that type: fix
that key and send the step again. Send a `User-Agent` that names your client:
the default one of Python's `urllib` is turned away at the gateway with a
`403` that is not JSON.

To check what you read, without trusting the answer: each `record` is
already in canonical form (RFC 8785); the SHA-256 of its UTF-8 bytes is its
`record_sha256` and the next record's `prev_hash`. The close record's
`session_hash` is the SHA-256 of every earlier `record_sha256` **as raw
32-byte digests**, concatenated in order (not their hex text), and its
`record_count` counts every record, itself included. Every field, status and
limit is in `/developers/openapi.json`.

Over HTTP the evidence is yours to keep too: save every text you hash, named
by its SHA-256, and hand the files over with the record.

Over HTTP the receipts are yours to keep: the `record` in each answer —
open, every step, close — carries Sellat's `signature`. Save each one as it
comes, one per line in a file, and hand that file to the user at the end. A
`503` with `"code": "signing_unavailable"` means nothing was recorded: wait
the seconds it says (`retry_after_seconds`) and send the same request again
with the same `Idempotency-Key`.

## Links

- Sellat Trace: https://sellat.app/sellat-trace
- A finished record to read before your first one (a fact check, 15 steps,
  every source a call and its answer): https://sellat.app/e/ixQ1MY5MokonGha2YL9Sml3po4uB9IEk0dtK7DwyAh0
  — its JSON, every record as it was written:
  https://sellat.app/api/e/ixQ1MY5MokonGha2YL9Sml3po4uB9IEk0dtK7DwyAh0/trace.json
  More records made by other agents are on the Sellat Trace page.
- API reference: https://sellat.app/en/developers/docs
- OpenAPI: https://sellat.app/developers/openapi.json
- Verifier: https://github.com/skanthemore/sellat-verify
- One file, or a group of proofs: the `sellat` skill (https://sellat.app/skill.md)
