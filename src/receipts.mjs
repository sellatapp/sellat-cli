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
 * Nothing here throws: a receipt that cannot be kept never undoes a step
 * that was recorded. The caller says so instead.
 */

import { appendFileSync, mkdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fromJsonl, jcs } from './trace.mjs';

const TRACE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Where receipts are kept, or null when the user switched them off. */
export function receiptsDir(env = process.env) {
  if (/^(off|0|false|no)$/i.test(env.SELLAT_RECEIPTS ?? '')) return null;
  return env.SELLAT_RECEIPTS_DIR?.trim() || join(homedir(), '.sellat', 'receipts');
}

/** The receipts file of one trace, or null (receipts off, or not a trace id). */
export function receiptsPath(traceId, env = process.env) {
  const dir = receiptsDir(env);
  return dir && TRACE_ID.test(String(traceId ?? '')) ? join(dir, `${String(traceId).toLowerCase()}.jsonl`) : null;
}

/** The receipts kept for a trace, oldest first; none when there is no file or it cannot be read. */
export function readReceipts(traceId, env = process.env) {
  const path = receiptsPath(traceId, env);
  if (!path) return [];
  try {
    return fromJsonl(readFileSync(path, 'utf8')).filter(isObject);
  } catch {
    return [];
  }
}

/**
 * Keeps one receipt. Returns `{ kept: true, path }`, `{ kept: false, why }`
 * when there is nothing to keep (an unsigned record, receipts off, one
 * already kept), or `{ kept: false, error }` when writing failed.
 */
export function keepReceipt(traceId, record, env = process.env) {
  if (!isObject(record) || typeof record.signature !== 'string') return { kept: false, why: 'unsigned' };
  const path = receiptsPath(traceId, env);
  if (!path) return { kept: false, why: 'off' };
  try {
    // A step sent again answers the record already written: one receipt, not two.
    if (readReceipts(traceId, env).some((held) => held.record_id === record.record_id)) return { kept: false, why: 'already', path };
    mkdirSync(receiptsDir(env), { recursive: true, mode: 0o700 });
    appendFileSync(path, `${jcs(record)}\n`, { mode: 0o600 });
    return { kept: true, path };
  } catch (error) {
    return { kept: false, error: error instanceof Error ? error.message : String(error), path };
  }
}
