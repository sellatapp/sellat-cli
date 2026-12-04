/**
 * The receipts of a trace, kept on this machine.
 *
 * Sellat signs every record of a trace when it arrives, and the answer to
 * `trace start`, `trace step` and `trace end` is that signed record. Kept
 * here, it is a receipt: the recorder's signed word that this record is at
 * this place of this trace. If the trace is ever shown with another record
 * there, the receipt contradicts it (`sellat trace show`, `sellat trace
 * verify` and `sellat-verify trace --receipts` compare them).
 *
 * One file per trace, one record per line, in `~/.sellat/receipts/` — or the
 * directory in `SELLAT_RECEIPTS_DIR`; `SELLAT_RECEIPTS=off` keeps none. A
 * receipt holds what the record holds: what the agent wrote in that step,
 * hidden on the link or not. The files are created readable by their owner
 * only.
 *
 * Nothing here throws — not for a file that cannot be written, a line that
 * cannot be read, or a machine without a home directory: a receipt that
 * cannot be kept never undoes a step that was recorded. The caller is told,
 * and says so. Whether a record deserves to be kept (its signature, its
 * trace) is the caller's check, made before calling `keepReceipt`.
 */

import { appendFileSync, mkdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { jcs } from './trace.mjs';

const TRACE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Where receipts are kept; null when the user switched them off, or there is nowhere to keep them. */
export function receiptsDir(env = process.env) {
  if (/^(off|0|false|no)$/i.test(env.SELLAT_RECEIPTS ?? '')) return null;
  if (env.SELLAT_RECEIPTS_DIR?.trim()) return env.SELLAT_RECEIPTS_DIR.trim();
  try {
    // A user without an entry in the system and no HOME has no home directory: Node throws.
    return join(homedir(), '.sellat', 'receipts');
  } catch {
    return null;
  }
}

/** The receipts file of one trace, or null (receipts off, nowhere to keep them, or not a trace id). */
export function receiptsPath(traceId, env = process.env) {
  const dir = receiptsDir(env);
  return dir && TRACE_ID.test(String(traceId ?? '')) ? join(dir, `${String(traceId).toLowerCase()}.jsonl`) : null;
}

/**
 * The receipts kept for a trace, oldest first: `{ records, unreadable, path }`.
 * A line that cannot be read (a write cut by a full disk) is counted, never
 * allowed to hide the others: one bad line must not make every receipt of the
 * trace vanish without a word.
 */
export function readReceipts(traceId, env = process.env) {
  const path = receiptsPath(traceId, env);
  const none = { records: [], unreadable: 0, path };
  if (!path) return none;
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return none;
  }
  const records = [];
  let unreadable = 0;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      const record = JSON.parse(line);
      if (isObject(record)) records.push(record);
      else unreadable += 1;
    } catch {
      unreadable += 1;
    }
  }
  return { records, unreadable, path };
}

/**
 * Keeps one receipt. Returns `{ kept: true, path }`, `{ kept: false, why }`
 * when there is nothing to keep (an unsigned record, receipts off, one
 * already kept), or `{ kept: false, error }` when writing failed.
 */
export function keepReceipt(traceId, record, env = process.env) {
  if (!isObject(record) || typeof record.signature !== 'string') return { kept: false, why: 'unsigned' };
  let path = null;
  try {
    path = receiptsPath(traceId, env);
    if (!path) return { kept: false, why: 'off' };
    // A step sent again answers the record already written: one receipt, not two.
    if (readReceipts(traceId, env).records.some((held) => held.record_id === record.record_id)) return { kept: false, why: 'already', path };
    mkdirSync(receiptsDir(env), { recursive: true, mode: 0o700 });
    // On a line of its own, whatever the last write left: a line cut short must not swallow this one.
    let lead = '';
    try {
      const before = readFileSync(path, 'utf8');
      lead = before && !before.endsWith('\n') ? '\n' : '';
    } catch {
      lead = '';
    }
    appendFileSync(path, `${lead}${jcs(record)}\n`, { mode: 0o600 });
    return { kept: true, path };
  } catch (error) {
    return { kept: false, error: error instanceof Error ? error.message : String(error), path };
  }
}
