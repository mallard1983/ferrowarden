// docker/kv-seed-prep.js
//
// The first of the two steps of the KV test stack's setup (docker-compose.test.yml,
// `kv-seed-prep`, then `kv-setup`; docs/kv-backend.md). A pure file-to-file
// transform: it reads the seed files and the documentation, and writes the
// files that docker/kv-setup.sh feeds to the server's own CLI (`bao` or
// `vault`) in the next step. It has no network, no environment and no
// credentials: every path below is a constant, and nothing it reads or writes
// is secret (the seed values are fixtures).
//
// Output, in /out (a volume that kv-setup mounts read-only):
//   policy.hcl                 the first ```hcl block of docs/kv-backend.md,
//                              as it is written there, so that the
//                              documentation is what is tested
//   policy-managed.hcl         that block and the second one (the write
//                              section for creating and rotating under
//                              agents/managed/), as the documentation says
//                              to put them together
//   secrets/NNNN/name          the secret's name below `agents/`
//   secrets/NNNN/data.json     its data, for `kv put @file`
//   secrets/NNNN/meta.json     {"custom_metadata": {...}}, for `write @file`
//   secrets/NNNN/data.want     the data as `kv get -field=data -format=json`
//                              prints it, to tell a secret that is already as
//                              wanted (see goJson)
//   secrets/NNNN/meta.want     likewise for the custom metadata; absent when
//                              there is none
//   secrets/NNNN/deleted       present when the secret is to be soft-deleted
//   secrets/NNNN/ssh-files     only for an SSH key (see below): the name of the
//                              key files in secrets-test/ that its data is made
//                              from; the secret has no data.json or data.want
//
// What it seeds: the same credentials as the native stack
// (tests/seed/credentials.json) as KV secrets, and the KV-only cases of
// tests/seed/kv.json (no binding, soft-deleted, a bad reminder value, a nested
// name). The mapping from a seed item to a KV secret (docs/kv-backend.md, "How
// a secret becomes a credential"):
//   value -> `password`, username -> `username`, totp -> `totp`, note ->
//   `notes`; every custom field -> a data key of its name (a linked field, a
//   field whose name is used twice, and the reserved `ferrowarden_*` fields are
//   not data); `ferrowarden_uris` -> custom_metadata (the item's URIs, space
//   separated), `ferrowarden_approval`, `ferrowarden_approval_max_minutes` and the
//   two rotation fields likewise.
//   Cards, identities, SSH keys, re-prompt items and archived items are
//   Vaultwarden's: not seeded (the two SSH keys of the SSH end-to-end suite are
//   KV-only entries of tests/seed/kv.json: see below). tests/integration.rs derives the expected
//   listing from the same files with the same mapping, written on its own.
//
// The SSH keys are the one case where the data is not a seed fixture: an entry
// of tests/seed/kv.json with `ssh_key_files` names the key files that
// scripts/dev-setup.* made in secrets-test/ (test_ssh_read_key and its .pub),
// and kv-setup builds the secret's `private_key` and `public_key` from them.
// This step has no environment and reads no secret, so it passes on only the
// name; no key is a literal in the repository.
//
// It stops, writing nothing, on a duplicate name (a duplicate would silently
// overwrite an earlier entry), on a name or a value the CLI step cannot pass
// on faithfully, and on a documentation whose first hcl block is not the
// read-only policy or whose second one is not the managed write section. Its messages are fixed text.

'use strict';

const fs = require('fs');
const path = require('path');

const SEED = '/seed/credentials.json';
const KV_SEED = '/seed/kv.json';
const DOCS = '/docs/kv-backend.md';
const OUT = '/out';

const MOUNT = 'secret';
const PREFIX = 'agents';

function fail(msg) {
  console.error(`[kv-seed-prep] ERROR: ${msg}`);
  process.exit(1);
}

// The ferrowarden_* custom fields of a Vaultwarden item are KV custom_metadata.
const METADATA_FIELDS = [
  'ferrowarden_approval',
  'ferrowarden_approval_max_minutes',
  'ferrowarden_rotate_days',
  'ferrowarden_rotate_date',
];

// A seed item as { name, data, metadata }, or null when the item is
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
  return { name: item.name, data, metadata, deleted: false };
}

// The documented minimal read-only policy: the first ```hcl block of
// docs/kv-backend.md, as it is written there.
function documentedPolicies() {
  let text;
  try {
    text = fs.readFileSync(DOCS, 'utf8');
  } catch {
    return fail('cannot read the documentation');
  }
  const blocks = [...text.matchAll(/```hcl\r?\n([\s\S]*?)```/g)].map((m) => m[1]);
  if (blocks.length < 2) return fail('the documentation has fewer than two hcl blocks');
  const [policy, writes] = blocks;
  if (!policy.includes(`path "${MOUNT}/data/${PREFIX}/*"`) || policy.includes('"create"')) {
    return fail('the first hcl block of the documentation is not the read-only policy');
  }
  // The second block is what is added for creating and rotating: the managed
  // folder and nothing else.
  const managed = `${MOUNT}/data/${PREFIX}/managed/*`;
  const managedMeta = `${MOUNT}/metadata/${PREFIX}/managed/*`;
  // Each stanza: its path and its capabilities.
  const stanzas = [...writes.matchAll(/path "([^"]+)"\s*\{\s*capabilities = \[([^\]]*)\]/g)].map((m) => [m[1], m[2]]);
  const caps = (name) => (stanzas.find(([n]) => n === name) || [name, ''])[1];
  if (
    stanzas.length !== 2 ||
    !stanzas.some(([n]) => n === managed) ||
    !stanzas.some(([n]) => n === managedMeta) ||
    // The data: create, update, read. The metadata: read, list and patch.
    /"(patch|delete|sudo)"/.test(caps(managed)) ||
    !caps(managedMeta).includes('"patch"') ||
    /"(create|update|delete|sudo)"/.test(caps(managedMeta))
  ) {
    return fail('the second hcl block of the documentation is not the managed write policy');
  }
  // The policy of the stack's role: the read-only policy and the write
  // section, as the documentation says to add it.
  return { policy, managedPolicy: `${policy}\n${writes}` };
}

function readJson(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return fail('cannot read a seed file');
  }
  try {
    return JSON.parse(text);
  } catch {
    // The parser's message can quote the text; say nothing of it.
    return fail('a seed file is not valid JSON');
  }
}

// A name goes to the CLI as a path: nothing that the CLI or the URL would
// read as something else, no empty or dot segment, no control character.
function checkName(name) {
  const ok =
    typeof name === 'string' &&
    name !== '' &&
    !/[\u0000-\u001f\u007f?#%\\]/.test(name) &&
    name.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
  if (!ok) fail('a seed secret has a name that the setup cannot pass to the server as a path');
}

function checkStrings(map) {
  for (const value of Object.values(map)) {
    if (typeof value !== 'string') fail('a seed secret has a value that is not a string');
  }
}

// `kv get -field=data -format=json` and `read -field=custom_metadata
// -format=json` print a map the way Go's encoding/json does: keys in byte
// order, two-space indent, and <, >, & and U+2028/2029 as \u escapes, with no
// trailing newline. kv-setup.sh compares the server's answer with this
// rendering, byte for byte, to leave a secret that is already as wanted
// alone. If a rendering ever differed, the secret would only be written again
// (a new version with the same content): it is never kept by mistake.
function goJson(map) {
  const keys = Object.keys(map).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  if (keys.length === 0) return '{}';
  const str = (s) =>
    JSON.stringify(s).replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return `{\n${keys.map((k) => `  ${str(k)}: ${str(map[k])}`).join(',\n')}\n}`;
}

function write(file, text) {
  fs.writeFileSync(file, text, { mode: 0o644 });
}

function main() {
  const entries = [];
  for (const item of readJson(SEED)) {
    const mapped = mapItem(item);
    if (mapped) entries.push(mapped);
  }
  for (const e of readJson(KV_SEED)) {
    if (e.ssh_key_files !== undefined && !/^[a-z][a-z0-9_]*$/.test(e.ssh_key_files)) {
      fail('a seed secret names key files that the setup cannot pass on');
    }
    entries.push({
      name: e.name,
      data: e.data || {},
      metadata: e.custom_metadata || {},
      deleted: e.deleted === true,
      sshKeyFiles: e.ssh_key_files,
    });
  }
  const seen = new Set();
  for (const entry of entries) {
    checkName(entry.name);
    checkStrings(entry.data);
    checkStrings(entry.metadata);
    if (seen.has(entry.name)) fail('the seed has a secret name more than once; nothing was written');
    seen.add(entry.name);
  }
  const { policy, managedPolicy } = documentedPolicies();

  // Nothing is written before every check has passed. The volume's own
  // contents are replaced, so a run after the seed changed leaves nothing
  // of the old one.
  fs.mkdirSync(OUT, { recursive: true });
  for (const child of fs.readdirSync(OUT)) fs.rmSync(path.join(OUT, child), { recursive: true, force: true });
  write(path.join(OUT, 'policy.hcl'), policy);
  write(path.join(OUT, 'policy-managed.hcl'), managedPolicy);
  const dir = path.join(OUT, 'secrets');
  fs.mkdirSync(dir, { mode: 0o755 });
  entries.forEach((entry, i) => {
    const d = path.join(dir, String(i + 1).padStart(4, '0'));
    fs.mkdirSync(d, { mode: 0o755 });
    write(path.join(d, 'name'), entry.name);
    if (entry.sshKeyFiles === undefined) {
      write(path.join(d, 'data.json'), JSON.stringify(entry.data));
      write(path.join(d, 'data.want'), goJson(entry.data));
    } else {
      write(path.join(d, 'ssh-files'), entry.sshKeyFiles);
    }
    write(path.join(d, 'meta.json'), JSON.stringify({ custom_metadata: entry.metadata }));
    if (Object.keys(entry.metadata).length > 0) write(path.join(d, 'meta.want'), goJson(entry.metadata));
    if (entry.deleted) write(path.join(d, 'deleted'), '');
  });
  console.log(`[kv-seed-prep] prepared ${entries.length} secrets and the policy`);
}

main();
