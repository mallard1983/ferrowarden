// docker/gen-install-key.js
//
// Makes the ML-DSA-87 key pair of the SSH target's installer (docker-compose.test.yml,
// `install-key-gen`; scripts/dev-setup.*): the key Ferrowarden signs install tickets
// with (#18) and the key `ferrowarden-install` checks them with. A test fixture: the
// pair opens nothing outside the test stack.
//
// Output, in /secrets (the test stack's secrets-test/), both only when there
// is not a matching pair yet, so that a second run keeps the pair the stack already
// uses (a public file that is not the private key's, or an unreadable pair, is made
// again):
//   test_install_key       the private key, PKCS#8 DER (the seed form that
//                          aws-lc-rs's PqdsaKeyPair::from_pkcs8 reads). Mode 0644 (a test key).
//   test_install_key.pub   the public key, 2592 raw bytes, as the installer reads
//                          /etc/ferrowarden-exec/install.pub. Mode 0644: the
//                          ssh-target container reads it as a docker secret.
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DIR = '/secrets';
const PUBLIC_LEN = 2592;
const priv = path.join(DIR, 'test_install_key');
const pub = `${priv}.pub`;

function nonEmpty(file) {
  try {
    return fs.statSync(file).size > 0;
  } catch {
    return false;
  }
}

// The public file must be the public half of the private one: derive it from the
// private key and compare. A pair that does not match, or one that cannot be read,
// is made again (both files).
function pairMatches() {
  try {
    const key = crypto.createPrivateKey({
      key: fs.readFileSync(priv),
      format: 'der',
      type: 'pkcs8',
    });
    const derived = Buffer.from(crypto.createPublicKey(key).export({ format: 'jwk' }).pub, 'base64url');
    return derived.length === PUBLIC_LEN && derived.equals(fs.readFileSync(pub));
  } catch {
    return false;
  }
}

if (nonEmpty(priv) && nonEmpty(pub) && pairMatches()) {
  // A pair an older run made has a private key at 0600, which the container's
  // user cannot read: it gets the mode a new one has (a disposable test key).
  fs.chmodSync(priv, 0o644);
  fs.chmodSync(pub, 0o644);
  console.log('  Skipping: test_install_key already exists');
  process.exit(0);
}

const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-87');
const raw = Buffer.from(publicKey.export({ format: 'jwk' }).pub, 'base64url');
if (raw.length !== PUBLIC_LEN) {
  throw new Error(`an ML-DSA-87 public key is ${PUBLIC_LEN} bytes, not ${raw.length}`);
}
// Written through a temporary name and renamed, so that an interrupted run
// leaves no half file.
function put(file, data, mode) {
  const tmp = `${file}.tmp`;
  fs.rmSync(tmp, { force: true });
  fs.writeFileSync(tmp, data, { mode });
  fs.chmodSync(tmp, mode);
  fs.renameSync(tmp, file);
}
// 0644 like every secret of the test stack: Docker mounts a file secret with the
// host's mode, and Ferrowarden's own user must read it. A disposable test key.
put(priv, privateKey.export({ type: 'pkcs8', format: 'der' }), 0o644);
put(pub, raw, 0o644);
console.log('  Generated: test_install_key, test_install_key.pub');
