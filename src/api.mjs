/**
 * Minimal client for the SELLAT API v2 (https://sellat.app/developers).
 *
 * Hash-only by design — the proof endpoints never accept file contents:
 *
 *   POST   /api/v2/proofs                      { hash, name?, metadata?, qualified?, group?, note? } → 201
 *   GET    /api/v2/proofs/:id                   state, anchors, Bitcoin, seal, URLs
 *   GET    /api/v2/proofs?limit&cursor&group    the account's proofs, or one group's
 *   GET    /api/v2/groups?limit&cursor&name     the account's groups (the dashboard's evidence files)
 *   GET    /api/v2/groups/:id                   one group: name, proofs, link
 *   POST   /api/v2/groups/:id/link              switch the group's public link on
 *   DELETE /api/v2/groups/:id/link              pause it
 *   POST   /api/v2/proofs/:id/qualified         the qualified eIDAS seal
 *   GET    /api/v2/proofs/:id/qualified.tsr     the RFC 3161 token
 *   GET    /api/v2/proofs/:id/certificate.pdf   the certificate
 *   GET    /api/v2/proofs/:id/evidence.zip      the evidence package
 *   PUT    /api/v2/proofs/:id/original          custody of the original (the one call that sends bytes, on purpose)
 *   GET    /api/v2/proofs/:id/original          download it
 *   DELETE /api/v2/proofs/:id/original          end custody; the proof is untouched
 *   GET    /api/v2/account                      seals, custody, today's budget
 *   POST   /api/v2/traces                       open a trace (a chained group): its genesis record
 *   POST   /api/v2/traces/:id/steps             one step, chained to the one before, with or without a file
 *   POST   /api/v2/traces/:id/close             the close record; the trace takes no more
 *   GET    /api/v2/traces/:id?from&limit        the trace, its verdict, its records by page
 *   POST   /api/v2/traces/:id/hidden            which steps its link hides
 *
 * Every record of a trace is signed by Sellat when it arrives. When no
 * signature can be had the API answers 503 `signing_unavailable`, having
 * written nothing, and asks for the same request again: the three trace
 * writes below do that by themselves, a few times, and a step always carries
 * an `Idempotency-Key` (its own, when the caller gave none) so a request sent
 * again is never a second record.
 *
 * Proofs are batched in a Merkle tree and anchored on Polygon within
 * minutes; every batch root is also attested on Bitcoin through
 * OpenTimestamps. Full reference: docs/api.md in the sellat-app repository.
 */

import { randomUUID } from 'node:crypto';

export class SellatApiError extends Error {
  constructor(message, { status, code, retryAfterSeconds, details } = {}) {
    super(message);
    this.name = 'SellatApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
    this.details = details;
  }
}

/** How many times in all a trace write is sent while Sellat cannot sign. */
export const SIGNING_ATTEMPTS = 4;

export function createClient({
  token,
  baseUrl = 'https://sellat.app',
  fetchImpl = fetch,
  /** Called before each wait for the signer: `{ attempt, attempts, waitSeconds }`. */
  onSigningRetry,
  /** Tests only. */
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
} = {}) {
  if (!token) {
    throw new SellatApiError(
      'Missing API token. Set SELLAT_API_TOKEN or pass --token. Create one in your dashboard: https://sellat.app/dashboard#api-keys'
    );
  }

  const base = baseUrl.replace(/\/+$/, '');

  async function request(method, path, { body, rawBody, contentType, headers = {}, binary = false } = {}) {
    // A server that accepts and never answers must not hang the command. Uploads of an
    // original carry their own bytes and may take long: they are not timed out here.
    const timeout = rawBody === undefined ? { signal: AbortSignal.timeout(120_000) } : {};
    const response = await fetchImpl(`${base}${path}`, {
      ...timeout,
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(rawBody !== undefined ? { 'Content-Type': contentType ?? 'application/octet-stream' } : {}),
        ...headers,
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      ...(rawBody !== undefined ? { body: rawBody } : {}),
    });

    if (response.ok && binary) {
      return {
        bytes: Buffer.from(await response.arrayBuffer()),
        contentType: response.headers.get('content-type'),
        fileName: fileNameFrom(response.headers.get('content-disposition')),
        status: response.status,
      };
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      /* non-JSON error body — handled below via status */
    }

    // v2 errors are { error: { code, message, … } }; v1 used { success: false, error: "…" }.
    const error = payload?.error;
    const message = typeof error === 'object' && error ? error.message : typeof error === 'string' ? error : null;
    const code = typeof error === 'object' && error ? error.code : undefined;

    if (response.status === 401) {
      throw new SellatApiError('Invalid or revoked API token.', { status: 401, code: 'unauthorized' });
    }
    if (response.status === 402) {
      // A trace's free steps used up is not a seal problem: buying seals does not bring them back.
      if (error?.reason === 'free_steps_used_up') {
        throw new SellatApiError(message ?? 'The free Sellat Trace steps of this account are used up.', {
          status: 402,
          code: 'free_steps_used_up',
          details: error,
        });
      }
      const remaining = error?.seals_remaining ?? 0;
      throw new SellatApiError(
        `${message ?? 'No qualified seals left.'} (seals remaining: ${remaining}) → ${error?.buy_url ?? 'https://sellat.app/precios'}`,
        { status: 402, code: 'payment_required', details: error }
      );
    }
    if (response.status === 429) {
      const retryAfterSeconds = Number(response.headers.get('retry-after') ?? 60);
      throw new SellatApiError(`${message ?? 'Rate limited'} — retry in ${retryAfterSeconds}s.`, {
        status: 429,
        code: code ?? 'rate_limited',
        retryAfterSeconds,
        details: error,
      });
    }
    if (!response.ok || payload?.success === false) {
      throw new SellatApiError(message ?? `API answered HTTP ${response.status}.`, {
        status: response.status,
        code,
        details: typeof error === 'object' ? error : undefined,
      });
    }
    // A success with a body that is not JSON (cut, or not the API) is not an answer.
    if (payload === null || typeof payload !== 'object') {
      throw new SellatApiError(`The API answered HTTP ${response.status} with a body that is not JSON.`, { status: response.status, code: 'bad_answer' });
    }

    return payload;
  }

  const proofPath = (id) => `/api/v2/proofs/${encodeURIComponent(id)}`;
  /**
   * Sends a trace write again while the API says it could not sign. Safe: a
   * `signing_unavailable` answer wrote nothing, and a step carries its key.
   */
  async function whileSigning(send) {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await send();
      } catch (error) {
        if (!(error instanceof SellatApiError) || error.code !== 'signing_unavailable' || attempt >= SIGNING_ATTEMPTS) throw error;
        const asked = Number(error.details?.retry_after_seconds);
        const waitSeconds = Math.min(Math.max(Number.isFinite(asked) ? asked : 5, 1), 15);
        onSigningRetry?.({ attempt, attempts: SIGNING_ATTEMPTS, waitSeconds });
        await sleep(waitSeconds * 1000);
      }
    }
  }

  const tracePath = (id) => `/api/v2/traces/${encodeURIComponent(id)}`;
  const groupPath = (id) => `/api/v2/groups/${encodeURIComponent(id)}`;

  return {
    /**
     * Create a proof from a SHA-256. `qualified: true` also issues the qualified
     * seal in the same call. `group` files it under one of the account's groups
     * by name, created the first time: one group for the steps of one job.
     * `note` is your own line about the file, shown with it in the dashboard and
     * on the group's link; it is not part of the proof and `''` removes it.
     * Returns the proof object (`id`, `state`, `group`, `urls`…).
     */
    create({ hash, name, metadata, size, mimeType, qualified, group, note, idempotencyKey }) {
      return request('POST', '/api/v2/proofs', {
        body: {
          hash,
          ...(name !== undefined ? { name } : {}),
          ...(metadata !== undefined ? { metadata } : {}),
          ...(size !== undefined ? { size } : {}),
          ...(mimeType !== undefined ? { mime_type: mimeType } : {}),
          ...(qualified ? { qualified: true } : {}),
          ...(group !== undefined ? { group } : {}),
          ...(note !== undefined ? { note } : {}),
        },
        headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {},
      });
    },

    /** The proof as it stands now: state, anchors, Bitcoin, seal, original, URLs. */
    get(id) {
      return request('GET', proofPath(id));
    },

    /** One page of the account's proofs, newest first. `group` (an id) keeps one group's. */
    list({ limit, cursor, group } = {}) {
      const params = new URLSearchParams();
      if (limit) params.set('limit', String(limit));
      if (cursor) params.set('cursor', String(cursor));
      if (group) params.set('group', String(group));
      const query = params.toString();
      return request('GET', `/api/v2/proofs${query ? `?${query}` : ''}`);
    },

    /** One page of the account's groups, newest first. `name` finds one group by its exact name. */
    groups({ limit, cursor, name, lang } = {}) {
      const params = new URLSearchParams();
      if (limit) params.set('limit', String(limit));
      if (cursor) params.set('cursor', String(cursor));
      if (name) params.set('name', String(name));
      if (lang) params.set('lang', String(lang));
      const query = params.toString();
      return request('GET', `/api/v2/groups${query ? `?${query}` : ''}`);
    },

    /** One group: its name, how many proofs it holds and its link. */
    group(id, { lang } = {}) {
      return request('GET', `${groupPath(id)}${lang ? `?lang=${encodeURIComponent(lang)}` : ''}`);
    },

    /**
     * Switch the group's public link on. Whoever holds the URL sees the group's
     * name and each proof's name, without an account. Nothing is public before this.
     */
    openLink(id, { lang } = {}) {
      return request('POST', `${groupPath(id)}/link${lang ? `?lang=${encodeURIComponent(lang)}` : ''}`);
    },

    /** Pause the link: the URL stops opening until it is switched on again. */
    closeLink(id, { lang } = {}) {
      return request('DELETE', `${groupPath(id)}/link${lang ? `?lang=${encodeURIComponent(lang)}` : ''}`);
    },

    /** The qualified eIDAS seal. Spends a seal from the account; 402 when there is none. */
    seal(id) {
      return request('POST', `${proofPath(id)}/qualified`);
    },

    /** The RFC 3161 token, DER. */
    tsr(id) {
      return request('GET', `${proofPath(id)}/qualified.tsr`, { binary: true });
    },

    certificate(id, { lang = 'en' } = {}) {
      return request('GET', `${proofPath(id)}/certificate.pdf?lang=${encodeURIComponent(lang)}`, { binary: true });
    },

    evidence(id, { lang = 'en' } = {}) {
      return request('GET', `${proofPath(id)}/evidence.zip?lang=${encodeURIComponent(lang)}`, { binary: true });
    },

    /** Deposit the original in custody. The only call that sends bytes — and only when you ask for it. */
    putOriginal(id, bytes, { contentType } = {}) {
      return request('PUT', `${proofPath(id)}/original`, { rawBody: bytes, contentType });
    },

    getOriginal(id) {
      return request('GET', `${proofPath(id)}/original`, { binary: true });
    },

    deleteOriginal(id) {
      return request('DELETE', `${proofPath(id)}/original`);
    },

    /** Plan, seals remaining, custody usage, today's proof budget. */
    account() {
      return request('GET', '/api/v2/account');
    },

    /**
     * Open a trace: a new group whose records are chained, each one carrying
     * the hash of the one before it, so none can be changed, removed or
     * reordered unnoticed. `agentVersion` is required; `agentId` (a URI) and
     * `principal` ({ principal_type, principal_id, authority_ref }) are what
     * the agent declares about itself — shown as declared, not checked.
     * `keepOriginals: true` is the account's choice to keep every step's
     * original in custody; the client then uploads each file after its step
     * (`putOriginal`). Free.
     */
    openTrace({ name, agentVersion, agentId, principal, keepOriginals }) {
      // Nothing was opened when the signer could not be had, so the name is still free.
      return whileSigning(() =>
        request('POST', '/api/v2/traces', {
          body: {
            name,
            agent_version: agentVersion,
            ...(keepOriginals ? { keep_originals: true } : {}),
            ...(agentId !== undefined ? { agent_id: agentId } : {}),
            ...(principal !== undefined ? { principal } : {}),
          },
        }),
      );
    },

    /**
     * One step. `actionType` is required: tool_call, tool_response, decision,
     * delegation, escalation or error, each with the `actionDetail` keys the
     * draft requires. `file` ({ hash, name?, size?, mime_type?, qualified? })
     * creates the file's own proof first; its hash, name, size and type are sent,
     * never its bytes. `outputHash` without a file: the hash of what the step
     * produced (the server fills it from `file` when there is one).
     */
    traceStep(id, { actionType, actionDetail, outcome, recordPhase, inputHash, outputHash, modelId, file, idempotencyKey }) {
      // One key for every sending of this step: the caller's, or one made here.
      const key = idempotencyKey || randomUUID();
      return whileSigning(() =>
        request('POST', `${tracePath(id)}/steps`, {
          body: {
            action_type: actionType,
            action_detail: actionDetail,
            ...(outcome !== undefined ? { outcome } : {}),
            ...(recordPhase !== undefined ? { record_phase: recordPhase } : {}),
            ...(inputHash !== undefined ? { input_hash: inputHash } : {}),
            ...(outputHash !== undefined ? { output_hash: outputHash } : {}),
            ...(modelId !== undefined ? { model_id: modelId } : {}),
            ...(file !== undefined ? { file } : {}),
          },
          headers: { 'Idempotency-Key': key },
        }),
      );
    },

    /**
     * The close record: it commits to every record before it. Closing twice is
     * harmless. `qualified: true` also seals the close record's hash with the
     * qualified eIDAS timestamp — one seal for the whole trace, spent from the
     * account (402 when there is none); asking again returns the same seal.
     */
    closeTrace(id, { qualified } = {}) {
      return whileSigning(() => request('POST', `${tracePath(id)}/close`, qualified ? { body: { qualified: true } } : {}));
    },

    /**
     * The trace, the server's verdict and one page of records as they were
     * hashed: `from` is a record position, `next_from` in the answer the next
     * page's, null at the end.
     */
    trace(id, { from, limit } = {}) {
      const params = new URLSearchParams();
      if (from) params.set('from', String(from));
      if (limit) params.set('limit', String(limit));
      const query = params.toString();
      return request('GET', `${tracePath(id)}${query ? `?${query}` : ''}`);
    },

    /**
     * Which steps the trace's link hides: the whole set, replaced; `[]` hides
     * none. A hidden step keeps its place and its hash on the link, its
     * content does not leave the server. Hiding is not erasing.
     */
    hideTraceSteps(id, sequences) {
      return request('POST', `${tracePath(id)}/hidden`, { body: { sequences } });
    },

    /** The trace with every record, read page by page. */
    async traceWithRecords(id) {
      const first = await this.trace(id, { limit: 500 });
      const rows = [...(first.record_list ?? [])];
      let next = first.next_from;
      while (next !== null && next !== undefined) {
        const page = await this.trace(id, { from: next, limit: 500 });
        rows.push(...(page.record_list ?? []));
        // A server that does not advance would loop for ever.
        next = page.next_from > next ? page.next_from : null;
      }
      return { view: first, rows };
    },
  };
}

/** True once the batch is anchored: the proof is independently verifiable from here on. */
export function isAnchored(proof) {
  return proof?.state === 'anchored' || proof?.state === 'confirmed';
}

export function isFailed(proof) {
  return proof?.state === 'failed';
}

function fileNameFrom(disposition) {
  if (!disposition) return null;
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(disposition);
  if (utf8) {
    try {
      return decodeURIComponent(utf8[1]);
    } catch {
      /* fall through */
    }
  }
  const plain = /filename="([^"]+)"/i.exec(disposition);
  return plain ? plain[1] : null;
}
