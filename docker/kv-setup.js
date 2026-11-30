// docker/kv-setup.js
//
// One-shot setup of the test stack's KV server (docker-compose.test.yml,
// `kv-setup`; docs/kv-backend.md): OpenBao or HashiCorp Vault, in server mode.
// Node's built-in modules only, over the server's HTTP API (the same calls for
// both servers).
//
// What it does, in order, and what it leaves alone when it is run again:
//   1. Waits for the server, and initialises it (one key share) if it is not
//      yet. The root token and the unseal key go to $SECRETS_DIR at once, in
//      files of mode 600 (kv_root_token, kv_unseal_key), and are never printed.
//      Initialised but without those files: stops and says how to start over.
//   2. Unseals it when it is sealed.
//   3. Enables KV version 2 at `secret/`, the AppRole auth method and
//      `userpass` (part 2 of #75 will sign in with it), when they are not.
//   4. Writes the policy `ferrowarden-read`, taken from the first ```hcl block
//      of docs/kv-backend.md: the documented minimal read-only policy, so that
//      the documentation is what is tested.
//   5. Writes the AppRole role `ferrowarden` (the documented settings), and the
//      role ID and a secret ID to $SECRETS_DIR (kv_role_id, kv_secret_id, mode
//      600). An existing secret ID that still signs in is kept.
//   6. Seeds the same credentials as the native stack (tests/seed/
//      credentials.json) as KV secrets under `agents/`, and the KV-only cases
//      of tests/seed/kv.json (no binding, soft-deleted, a bad reminder value, a
//      nested name). A secret that already holds what it should is not
//      written again.
//   7. Copies the CA's public certificate to $SECRETS_DIR/kv_ca.crt, for the
//      tests that call the server from the host.
//
// The mapping from a seed item to a KV secret (docs/kv-backend.md, "How a
// secret becomes a credential"):
//   value -> `password`, username -> `username`, totp -> `totp`, note ->
//   `notes`; every custom field -> a data key of its name (a linked field, a
//   field whose name is used twice, and the reserved `ferrowarden_*` fields are
//   not data); `ferrowarden_uris` -> custom_metadata (the item's URIs, space
//   separated), `ferrowarden_approval` and the two rotation fields likewise.
//   Cards, identities, SSH keys, re-prompt items and archived items are
//   Vaultwarden's: not seeded. tests/integration.rs derives the expected
//   listing from the same files with the same mapping, written on its own.
//
// Secrets stay off command lines and out of the log: only names, counts and
// HTTP statuses are printed, never a token, a key or a value.
//
// Environment:
//   KV_ADDR      the server (default https://kv-server:8200); its CA is the one
//                in $NODE_EXTRA_CA_CERTS (/pki/ca.crt)
//   SECRETS_DIR  where the files go (default /secrets)
//   KV_MAX_WAIT  seconds to wait for the server (default 90)

'use strict';

const fs = require('fs');
const path = require('path');

const ADDR = (process.env.KV_ADDR || 'https://kv-server:8200').replace(/\/+$/, '');
const SECRETS = process.env.SECRETS_DIR || '/secrets';
const MAX_WAIT = parseInt(process.env.KV_MAX_WAIT || '90', 10);
const SEED = process.env.KV_SEED_FILE || '/seed/credentials.json';
const KV_SEED = process.env.KV_ONLY_SEED_FILE || '/seed/kv.json';
const DOCS = process.env.KV_DOCS_FILE || '/docs/kv-backend.md';
const CA_FILE = process.env.NODE_EXTRA_CA_CERTS || '/pki/ca.crt';

const MOUNT = 'secret';
const PREFIX = 'agents';
const POLICY = 'ferrowarden-read';
const ROLE = 'ferrowarden';

function log(msg) {
  console.log(`[kv-setup] ${msg}`);
}

function fail(msg) {
  console.error(`[kv-setup] ERROR: ${msg}`);
  process.exit(1);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ── HTTP ─────────────────────────────────────────────────────────────────────

// One call. `token` goes in a header, `body` is sent as JSON. Returns
// { status, json } for any status; `expect` lists the statuses that are not an
// error. The error names the method, the path and the status, plus the
// server's own `errors` text (a message about the request, never data): never
// the body that was sent.
async function api(method, apiPath, { token, body, expect = [200, 204] } = {}) {
  const headers = {};
  if (token) headers['X-Vault-Token'] = token;
  let payload;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${ADDR}/v1/${apiPath}`, {
    method,
    headers,
    body: payload,
    signal: AbortSignal.timeout(20000),
  });
  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (!expect.includes(res.status)) {
    const errors = json && Array.isArray(json.errors) ? json.errors.join('; ') : '';
    throw new Error(`${method} ${apiPath}: HTTP ${res.status}${errors ? ` (${errors})` : ''}`);
  }
  return { status: res.status, json };
}

const enc = (name) => name.split('/').map(encodeURIComponent).join('/');

// ── Files ────────────────────────────────────────────────────────────────────

function secretFile(name) {
  return path.join(SECRETS, name);
}

function readSecret(name) {
  try {
    return fs.readFileSync(secretFile(name), 'utf8').trim();
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    fail(
      `cannot read ${name} in ${SECRETS} (${e.code}). It was probably written by another user: ` +
        'remove the kv_* files in secrets-test/ that this script owns, and reset the stack with ' +
        '`docker compose -f docker-compose.test.yml down -v`, then run the setup again.',
    );
  }
  return null;
}

// A private file (mode 600), without a trailing newline: the value is read
// back as it is.
function writePrivate(name, value) {
  const file = secretFile(name);
  // A new file, so that it is ours and its mode is 600: one the setup script
  // rewrote (for the other UIDs) belongs to someone else and cannot be chmod-ed.
  fs.rmSync(file, { force: true });
  fs.writeFileSync(file, value, { mode: 0o600 });
  fs.chmodSync(file, 0o600);
}

// ── Server ───────────────────────────────────────────────────────────────────

async function waitFor(what, probe) {
  const deadline = Date.now() + MAX_WAIT * 1000;
  let last = '';
  for (;;) {
    try {
      const ok = await probe();
      if (ok) return;
    } catch (e) {
      last = e.cause && e.cause.code ? e.cause.code : e.message;
    }
    if (Date.now() >= deadline) fail(`${what} did not become ready within ${MAX_WAIT}s ${last ? `(${last})` : ''}`);
    await sleep(2000);
  }
}

async function ensureInitialised() {
  await waitFor('the KV server', async () => {
    const r = await api('GET', 'sys/seal-status', { expect: [200, 503, 501] });
    return r.json !== null;
  });
  const init = (await api('GET', 'sys/init')).json;
  if (init.initialized) {
    if (readSecret('kv_root_token') === null || readSecret('kv_unseal_key') === null) {
      fail(
        'the server is initialised, but secrets-test/ has no kv_root_token and kv_unseal_key to go with it. ' +
          'Reset the KV stack: `docker compose -f docker-compose.test.yml down -v` (the test project only), ' +
          'then run the setup again.',
      );
    }
    return;
  }
  const res = (await api('PUT', 'sys/init', { body: { secret_shares: 1, secret_threshold: 1 } })).json;
  const key = Array.isArray(res.keys) ? res.keys[0] : null;
  if (!res.root_token || !key) fail('the server answered the init without a root token and a key');
  // First thing, before anything can go wrong: the only copy of both.
  writePrivate('kv_unseal_key', key);
  writePrivate('kv_root_token', res.root_token);
  log('initialised the server (one key share); the root token and the unseal key are in secrets-test/');
}

async function ensureUnsealed() {
  const status = (await api('GET', 'sys/seal-status')).json;
  if (status.sealed) {
    const key = readSecret('kv_unseal_key');
    if (!key) fail('the server is sealed and there is no kv_unseal_key');
    await api('PUT', 'sys/unseal', { body: { key } });
    log('unsealed the server');
  }
  // Active: the server answers 200 on sys/health once it has taken the lock.
  await waitFor('the server to become active', async () => {
    const r = await api('GET', 'sys/health', { expect: [200, 429, 472, 473, 501, 503] });
    return r.status === 200;
  });
}

async function ensureMounts(token) {
  const mounts = (await api('GET', 'sys/mounts', { token })).json;
  const current = mounts.data && mounts.data[`${MOUNT}/`];
  if (!current) {
    await api('POST', `sys/mounts/${MOUNT}`, { token, body: { type: 'kv', options: { version: '2' } } });
    log(`enabled KV version 2 at ${MOUNT}/`);
  } else if (current.type !== 'kv' || !current.options || current.options.version !== '2') {
    fail(`${MOUNT}/ exists but is not a KV version 2 mount`);
  }
  const auth = (await api('GET', 'sys/auth', { token })).json;
  for (const method of ['approle', 'userpass']) {
    if (!(auth.data && auth.data[`${method}/`])) {
      await api('POST', `sys/auth/${method}`, { token, body: { type: method } });
      log(`enabled the ${method} auth method`);
    }
  }
}

// The documented minimal read-only policy: the first ```hcl block of
// docs/kv-backend.md, as it is written there.
function documentedPolicy() {
  let text;
  try {
    text = fs.readFileSync(DOCS, 'utf8');
  } catch (e) {
    fail(`cannot read ${DOCS} (${e.code})`);
  }
  const m = /```hcl\r?\n([\s\S]*?)```/.exec(text);
  if (!m) fail(`${DOCS} has no hcl block`);
  const policy = m[1];
  if (!policy.includes(`path "${MOUNT}/data/${PREFIX}/*"`) || policy.includes('"create"')) {
    fail('the first hcl block of the documentation is not the read-only policy');
  }
  return policy;
}

async function ensurePolicyAndRole(token) {
  await api('PUT', `sys/policies/acl/${POLICY}`, { token, body: { policy: documentedPolicy() } });
  // The documented role: the policy only (no default policy), a service
  // token that lives an hour and can be renewed for a day.
  await api('POST', `auth/approle/role/${ROLE}`, {
    token,
    body: {
      token_policies: [POLICY],
      token_no_default_policy: true,
      token_ttl: '1h',
      token_max_ttl: '24h',
      token_type: 'service',
    },
  });
  const roleId = (await api('GET', `auth/approle/role/${ROLE}/role-id`, { token })).json.data.role_id;
  const have = { roleId: readSecret('kv_role_id'), secretId: readSecret('kv_secret_id') };
  let keep = false;
  if (have.roleId === roleId && have.secretId) {
    // Keep a secret ID that still signs in (and drop the token that proved it).
    const login = await api('POST', 'auth/approle/login', {
      body: { role_id: roleId, secret_id: have.secretId },
      expect: [200, 400, 403],
    });
    if (login.status === 200) {
      keep = true;
      // The read-only token cannot revoke itself (no default policy): the root
      // token does it.
      await api('POST', 'auth/token/revoke', { token, body: { token: login.json.auth.client_token } });
    }
  }
  if (!keep) {
    const secretId = (await api('POST', `auth/approle/role/${ROLE}/secret-id`, { token })).json.data.secret_id;
    writePrivate('kv_role_id', roleId);
    writePrivate('kv_secret_id', secretId);
    log('wrote the AppRole role ID and a new secret ID to secrets-test/');
  } else {
    log('kept the AppRole secret ID: it still signs in');
  }
}

// ── Seed ─────────────────────────────────────────────────────────────────────

// The ferrowarden_* custom fields of a Vaultwarden item are KV custom_metadata.
const METADATA_FIELDS = ['ferrowarden_approval', 'ferrowarden_rotate_days', 'ferrowarden_rotate_date'];

// A seed item as { name, data, custom_metadata }, or null when the item is
// Vaultwarden's alone (see the header).
function mapItem(item) {
  const kind = item.type || 'login';
  if (kind !== 'login' && kind !== 'secure_note') return null;
  if (item.reprompt || item.archived) return null;
  const login = kind === 'login';
  const empties = item.empty_string || [];
  const data = {};
  const metadata = {};
  if (login && (item.value !== undefined || empties.includes('password'))) data.password = item.value || '';
  if (login && (item.username !== undefined || empties.includes('username'))) data.username = item.username || '';
  if (login && (item.totp !== undefined || empties.includes('totp'))) data.totp = item.totp || '';
  if (item.note !== undefined || empties.includes('notes')) data.notes = item.note || '';

  const fields = item.fields || [];
  let reserved = null;
  for (const f of fields) {
    if (f.name === 'ferrowarden_uris') {
      if (typeof f.value === 'string' && f.value !== '') reserved = f.value;
    } else if (METADATA_FIELDS.includes(f.name)) {
      metadata[f.name] = f.value;
    } else if (
      f.type !== 'linked' &&
      fields.filter((g) => g.name === f.name).length === 1 &&
      typeof f.value === 'string'
    ) {
      data[f.name] = f.value;
    }
  }
  let uris = [];
  if (reserved !== null) {
    uris = reserved.split(/[,\r\n]/).map((u) => u.trim()).filter((u) => u !== '');
  } else if (login) {
    for (const u of item.uris || []) {
      if (typeof u === 'string') uris.push(u);
      else if (u.match !== 4 && u.match !== 5 && u.uri) uris.push(u.uri);
    }
  }
  if (uris.length > 0) metadata.ferrowarden_uris = uris.join(' ');
  return { name: item.name, data, metadata };
}

const sameMap = (a, b) => {
  const ka = Object.keys(a || {}).sort();
  const kb = Object.keys(b || {}).sort();
  return ka.length === kb.length && ka.every((k, i) => k === kb[i] && a[k] === b[k]);
};

// Write one secret, changing only what differs. Returns 'written' or 'kept'.
async function putSecret(token, entry) {
  const dataPath = `${MOUNT}/data/${PREFIX}/${enc(entry.name)}`;
  const metaPath = `${MOUNT}/metadata/${PREFIX}/${enc(entry.name)}`;
  const meta = await api('GET', metaPath, { token, expect: [200, 404] });
  let current = null;
  let deleted = false;
  if (meta.status === 200) {
    const v = meta.json.data.versions[String(meta.json.data.current_version)];
    deleted = !v || v.deletion_time !== '' || v.destroyed === true;
    if (!deleted) {
      const got = (await api('GET', dataPath, { token })).json.data;
      current = { data: got.data, metadata: got.metadata.custom_metadata || {} };
    }
  }
  if (entry.deleted) {
    if (meta.status === 200 && deleted) return 'kept';
    await api('POST', dataPath, { token, body: { data: entry.data } });
    await api('POST', metaPath, { token, body: { custom_metadata: entry.metadata } });
    await api('DELETE', dataPath, { token });
    return 'written';
  }
  if (current && sameMap(current.data, entry.data) && sameMap(current.metadata, entry.metadata)) return 'kept';
  await api('POST', dataPath, { token, body: { data: entry.data } });
  await api('POST', metaPath, { token, body: { custom_metadata: entry.metadata } });
  return 'written';
}

async function seed(token) {
  const items = JSON.parse(fs.readFileSync(SEED, 'utf8'));
  const entries = [];
  for (const item of items) {
    const mapped = mapItem(item);
    if (mapped) entries.push(mapped);
  }
  const kvOnly = JSON.parse(fs.readFileSync(KV_SEED, 'utf8'));
  for (const e of kvOnly) {
    entries.push({ name: e.name, data: e.data, metadata: e.custom_metadata || {}, deleted: e.deleted === true });
  }
  // Check every name before the first write: a duplicate (from either file or
  // across them) would silently overwrite an earlier entry, so write nothing.
  const seen = new Set();
  for (const entry of entries) {
    if (seen.has(entry.name)) fail(`the seed has the secret name ${JSON.stringify(entry.name)} more than once; nothing was written`);
    seen.add(entry.name);
  }
  let written = 0;
  let kept = 0;
  for (const entry of entries) {
    if ((await putSecret(token, entry)) === 'written') written += 1;
    else kept += 1;
  }
  log(`seeded ${entries.length} secrets under ${MOUNT}/${PREFIX}/ (${written} written, ${kept} already as wanted)`);
}

// ── Main ─────────────────────────────────────────────────────────────────────

(async () => {
  log(`waiting for the KV server at ${ADDR}`);
  await ensureInitialised();
  await ensureUnsealed();
  const token = readSecret('kv_root_token');
  if (!token) fail('there is no kv_root_token');
  await ensureMounts(token);
  await ensurePolicyAndRole(token);
  await seed(token);
  // Public: the CA the server's certificate is signed by.
  fs.copyFileSync(CA_FILE, secretFile('kv_ca.crt'));
  fs.chmodSync(secretFile('kv_ca.crt'), 0o644);
  log('done: the server is initialised, unsealed and configured');
})().catch((e) => fail(e.message));
