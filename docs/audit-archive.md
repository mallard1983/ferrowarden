# The audit archive

The [audit journal](events.md#the-audit-journal) is a local file on the host Ferrowarden runs on. Anyone who controls that host can change or delete it. The **audit archive** keeps a second copy somewhere they cannot reach: Ferrowarden encrypts each complete journal segment with [age](https://age-encryption.org/) and uploads it to S3-compatible storage under Object Lock, then deletes the local file.

Two properties matter:

- **Tamper-resistant.** The objects are written in Object Lock compliance mode until `retention_days` after the upload (default 90). Until that date no credential, not even the bucket owner's, can delete the object or shorten its lock. The date only ends the protection: nothing is deleted then unless the store has a lifecycle rule that expires old objects (set one if the archive should not grow forever). An upload can only add: it never replaces an object.
- **Ferrowarden cannot read what it uploaded.** It holds only the public age recipients. The identity (the private key) is made and kept elsewhere, so a compromised Ferrowarden host cannot read the archive. What has not been uploaded yet (the segment being written, and any waiting after failed uploads) is still on that host, in the clear, where its owner can read, change or delete it: the archive protects only what it already holds.

The archive is **off** unless `audit.s3.endpoint` is set. It needs the journal (a journal directory, or `keys_file`): with an endpoint and no journal the start is refused.

> **The archive is sensitive.** The records are the security events: key names, credential and target names, source addresses and, for SSH runs, the target, the matched rule and the result (never the command's text, and never a credential value). Encrypt to recipients that only the people who review the audit hold, and keep `retention_days` as short as your review process allows: **compliance mode cannot be undone**, so everything you upload stays in the bucket, readable to the holder of the identity, at least until its date passes, and after that until a lifecycle rule or a person deletes it.

## Setup

1. **Make the identity, off the Ferrowarden host.** It needs age 1.3 or later (the post-quantum recipients arrived in 1.3; the latest is 1.4.0):

   ```sh
   age-keygen -pq -o key.txt
   age-keygen -y key.txt        # prints the recipient: age1pq1...
   ```

   `key.txt` is the secret: store it where only the reviewers can read it (a password manager, an offline backup), and never on the Ferrowarden host or in the bucket. **Without it the archive cannot be read, by anyone.** Keep a copy.

2. **Make the recipients file** for Ferrowarden: the output of `age-keygen -y`, one recipient per line. Blank lines and lines starting with `#` are ignored; at least one recipient is required. With several recipients, any one of the identities can decrypt every segment (use two when one holder may be lost). Only post-quantum recipients (`age1pq1...`, the `mlkem768x25519` type) are accepted; a classical `age1...` recipient or an SSH key stops the start.

3. **Make the bucket with Object Lock enabled.** Object Lock can only be switched on at creation on most stores (AWS S3: "Enable Object Lock" when creating the bucket, which also turns on versioning). A bucket without it refuses the lock headers, and Ferrowarden's uploads fail.

4. **Make a writer** that can only add objects under the prefix (see [Policies](#policies)), and give Ferrowarden its credentials in the environment (see [Configuration](#configuration)).

5. **Configure and start:**

   ```toml
   [audit.s3]
   endpoint = "https://s3.example.lan:9000"
   bucket = "ferrowarden-audit"
   recipients_file = "/run/secrets/audit_recipients.txt"
   ```

   The `startup` event then says `archive` `on`, `archive_object_lock` (true or false) and `archive_recipients` (the short form of each recipient). A configured archive that cannot work (unreadable or empty recipients file, a recipient that is not post-quantum, a missing credential, a `ca_file` that is not a CA) stops the start, so a broken archive never looks like a working one. The first round runs at once, so a wrong bucket, key or certificate shows as an `audit_upload_failed` event, a log warning and `archive.failing` in the status within seconds, not after the first interval.

## Configuration

`[audit.s3]` in `ferrowarden.toml`, or the environment variable in the second column. An unknown key stops the start.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `endpoint` | `FERROWARDEN_AUDIT__S3__ENDPOINT` | empty (archive off) | The store's address, `https://host[:port]`, with no path, query or user. Plain `http` is refused |
| `region` | `FERROWARDEN_AUDIT__S3__REGION` | `us-east-1` | The region the requests are signed for (letters, digits and dashes). SeaweedFS, MinIO and most other stores accept the default |
| `bucket` | `FERROWARDEN_AUDIT__S3__BUCKET` | none, required | The bucket: 3 to 63 lowercase letters, digits, dots and dashes |
| `prefix` | `FERROWARDEN_AUDIT__S3__PREFIX` | `ferrowarden/` | The start of every object key: letters, digits, `-`, `_`, `.` and `/`, at most 256, not starting with `/`. Include the trailing `/` |
| `path_style` | `FERROWARDEN_AUDIT__S3__PATH_STYLE` | `true` | `true`: `https://host/bucket/key`, which every store takes. `false`: `https://bucket.host/key` |
| `ca_file` | `FERROWARDEN_AUDIT__S3__CA_FILE` | empty | A PEM file of extra CA certificates for the store (a private CA). The public roots are trusted as well |
| `recipients_file` | `FERROWARDEN_AUDIT__S3__RECIPIENTS_FILE` | none, required | The age recipients file: post-quantum recipients only, 1 to 64 (each adds about 1.6 KB to every segment's header) |
| `upload_interval_secs` | `FERROWARDEN_AUDIT__S3__UPLOAD_INTERVAL_SECS` | `300` | How often the live segment is ended and everything complete is uploaded. 10 to 86400 |
| `object_lock` | `FERROWARDEN_AUDIT__S3__OBJECT_LOCK` | `true` | Upload under Object Lock in compliance mode. `false` is for stores that have none (see [Object Lock](#object-lock)) |
| `retention_days` | `FERROWARDEN_AUDIT__S3__RETENTION_DAYS` | `90` | Days each object is locked against deletion, counted from its upload: the least time it is kept, not when it is deleted (that takes a lifecycle rule on the bucket). 1 to 36500. Not used with `object_lock = false` |

**Credentials** are never in the configuration file. They come from the environment only, each with a `_FILE` variant that names a file holding the value (the usual way with Docker secrets):

| Variable | `_FILE` variant |
|---|---|
| `FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID` | `FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID_FILE` |
| `FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY` | `FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY_FILE` |

Setting both the variable and its `_FILE` is an error. Each value must be printable ASCII without spaces. With `endpoint` not set they stop the start: they were set for an archive that would be off. The secret access key is kept in wiped memory, and neither is ever logged or put in an event.

**TLS.** The connection is https only and the store's certificate and name are always verified; there is no option to skip it. The public roots are trusted, plus the certificates in `ca_file` for a private CA. There is no proxy and no redirect is followed. The connection's key exchange and cipher suites follow the `[crypto]` profile of the `archive` class: `crypto.archive` (`FERROWARDEN_CRYPTO__ARCHIVE`), which defaults to `crypto.profile` ([tls.md](tls.md#the-crypto-section)). Check that the store supports a strict profile before you set one: under `cnsa2`, for example, it must offer TLS 1.3 with ML-KEM-1024, and uploads fail when it does not.

## What is uploaded

One object per complete journal segment, at

```text
{prefix}journal/{journal_id}/{yyyy}/{mm}/{dd}/segment-{seq:020}-{sha384}.jsonl.age
```

- `journal_id` is 32 hex characters, made when the journal was first created and written in the note of every segment's first (`open`) record, so it survives restarts. It names this journal; a second Ferrowarden with its own journal has its own.
- `yyyy/mm/dd` is the UTC date of the segment's first record.
- `seq` is the number of the segment's first record, zero-padded to 20 digits, so a listing sorts in order.
- `sha384` is the SHA-384 of the segment file, in hex (96 characters). Two different segments can't have the same name, even when they have the same number ([after a restore](#after-a-restore)). The name gives nothing of the content away: every segment holds hashes and random ids nobody can guess. Objects uploaded by 0.5.0 have no hash in their name; `ferrowarden audit` reads both.

The body is the segment file, byte for byte, encrypted as an age v1 file to every recipient in the file.

## The upload cycle

- At start, and then every `upload_interval_secs`, Ferrowarden **ends the segment being written** if it holds more than its first (`open`) record, and starts a new one. A journal with nothing new in it is not rotated.
- It then uploads every **complete** segment, **oldest first**. Each is read, encrypted in memory and put with `If-None-Match: *`, an `x-amz-checksum-sha256` the store checks before it keeps the object, and, under Object Lock, the compliance-mode headers. One upload may take up to 5 minutes.
- A segment is **deleted from the disk only after** the store answered success, or answered `412 Precondition Failed`, which means an object is already under that key (an earlier upload whose answer was lost). Ferrowarden can't read that object back (the writer has no read access), but the key holds the segment's own hash, so it was made for exactly this segment. Someone who holds the writer's credentials and has read the segment on the host could place another object there first. `ferrowarden audit verify` compares the content with the hash in the key and checks the chain, and shows such a substitution. The deletion is synced to the disk.
- A failure stops the round: the failed segment and the ones after it stay on the disk, in order. The next round comes after 30 seconds, then 60, doubling up to `upload_interval_secs`. The first round that uploads everything resets that.
- The stop cuts off an upload in progress. It is redone at the next start; if the store had already kept it, the answer is `412` and the local file is deleted then.

Because the archive only ends and uploads segments, **an upload failure refuses nothing**. The local journal stays the durable record, and the changes that grant access keep being refused only for the journal's own failures (`journal_unavailable`), never for the archive's.

Segments are deleted by Ferrowarden only here. Without an archive they are never deleted ([the journal](events.md#the-audit-journal)).

## Object Lock

With `object_lock = true` (the default) every object is put with `x-amz-object-lock-mode: COMPLIANCE` and a retain-until date of the upload time plus `retention_days`. In compliance mode nobody, including the root user of the account, can delete the object version or shorten its retention until the date passes. The bucket must have been created with Object Lock enabled.

**Turning Object Lock on later** locks only what is uploaded from then on. Objects uploaded while it was off stay unlocked, and so does one exception after the switch: a segment whose upload under `object_lock = false` reached the store but whose answer was lost is answered `412` when it is sent again, and is then deleted locally although its stored copy has no lock (the writer may not read an object's retention to tell). To leave no unlocked object behind, start the locked archive on a new `prefix` (or bucket), and keep or remove the old one on purpose.

`object_lock = false` is a **degraded mode** for stores without Object Lock. The objects can then be deleted or replaced by anyone with delete rights on the bucket, so the copy is protected only by those rights. Ferrowarden says so: a warning at start, `archive_object_lock` `false` in the `startup` event, `object_lock` `false` in the status, and a "Not locked" badge on the admin UI's status page.

Even without locks, **an upload can only add**. `If-None-Match: *` makes the store refuse a key that already exists, so credentials that are allowed to overwrite still cannot be used through Ferrowarden to replace a segment. A store that does not support `If-None-Match` on PUT or the `x-amz-checksum-sha256` header is **not supported**: it would overwrite an existing key, or accept a body it did not check.

Tested with SeaweedFS 4.58 (it is in the test stack; the integration test uploads, decrypts with stock `age`, checks the COMPLIANCE retention, and checks that the writer can neither read, overwrite nor delete a locked version). AWS S3, MinIO and other S3-compatible stores that support conditional writes, SHA-256 checksums and Object Lock should work; Ferrowarden has not been tested against them, and the AWS and MinIO policies below are untested examples.

## Policies

**The writer** (what Ferrowarden's credentials may do): add objects under the prefix and set their retention. No `GetObject`, no `DeleteObject`, no `ListBucket`: a stolen writer credential then cannot read, list or delete anything.

AWS S3 (replace `BUCKET` and the prefix):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": "arn:aws:s3:::BUCKET/ferrowarden/journal/*"
    }
  ]
}
```

`s3:PutObjectRetention` is needed because the upload carries the Object Lock headers. Leave it out only with `object_lock = false`.

SeaweedFS (the identities file given to `weed s3` or `weed server -s3` as `-s3.config`; this is what the test stack uses, with `ferrowarden-audit` as the bucket):

```json
{
  "identities": [
    {
      "name": "ferrowarden-writer",
      "credentials": [{ "accessKey": "WRITER_KEY_ID", "secretKey": "WRITER_SECRET" }],
      "actions": ["Write:BUCKET", "PutObjectRetention:BUCKET"]
    },
    {
      "name": "ferrowarden-reader",
      "credentials": [{ "accessKey": "READER_KEY_ID", "secretKey": "READER_SECRET" }],
      "actions": ["Read:BUCKET", "List:BUCKET", "GetObjectRetention:BUCKET"]
    }
  ]
}
```

`Write` alone is refused as soon as an upload carries the Object Lock headers, hence `PutObjectRetention`. SeaweedFS cannot narrow `Write` further: it also allows a delete without a version id, which only adds a delete marker (the locked version stays and is still readable by version), so with SeaweedFS the lock, not the policy, is what keeps a segment. Create the bucket with Object Lock, which SeaweedFS allows only at creation: `aws s3api create-bucket --bucket BUCKET --object-lock-enabled-for-bucket`.

MinIO (untested; an IAM policy attached to a user or service account used as the writer):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": ["arn:aws:s3:::BUCKET/ferrowarden/journal/*"]
    }
  ]
}
```

**The reader** (`ferrowarden audit`, or a person fetching a segment) needs to list and read:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::BUCKET",
      "Condition": { "StringLike": { "s3:prefix": ["ferrowarden/journal/*"] } }
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::BUCKET/ferrowarden/journal/*"
    }
  ]
}
```

Give the reader no write or delete right either.

## Reviewing the archive: `ferrowarden audit`

`ferrowarden audit verify` reads the archive back, decrypts every segment, joins the segments still on the host, and checks the **whole** hash chain, which the server's start does not (see below). `ferrowarden audit show` prints the checked records. Run it where the identity is kept, a reviewer's workstation, not on the Ferrowarden host: it reads no `ferrowarden.toml`, needs no vault, and is in every release build (Linux, macOS, Windows).

```sh
export FERROWARDEN_AUDIT_READER_ACCESS_KEY_ID_FILE=~/audit/reader-id
export FERROWARDEN_AUDIT_READER_SECRET_ACCESS_KEY_FILE=~/audit/reader-secret
ferrowarden audit verify \
  --endpoint https://s3.example.net --bucket ferrowarden-audit \
  --identity ~/audit/key.txt \
  --journal-dir ./copy-of-the-journal-dir
```

- **Sources.** `--endpoint`, `--bucket` (and `--prefix`, `--region`, `--path-style`, `--ca-file`, with the server's defaults; each can also come from the server's `FERROWARDEN_AUDIT__S3__*` variable) name the archive; `--identity` is the age identity file. `--tls-profile` (`compatible`, `cnsa1` or `cnsa2`) is an argument only, `compatible` when not given: the server's `crypto.archive` setting is not read, so give the same profile here if the store accepts only it. `--journal-dir` adds the segments that are still on the host: give it the journal directory, or a copy of it. Either source alone works; together they make one chain. The sources are listed first and then read one segment at a time, so memory does not grow with the journal: what is held is the copies of one segment (each read is limited to 128 MiB; a segment both archived and local is held twice while they are compared) and the chain's state. A segment the server archives and deletes while the tool runs is read from the archive; one the archive does not hold either is exit status 3.
- **Credentials.** The **reader's**, never the writer's: `FERROWARDEN_AUDIT_READER_ACCESS_KEY_ID` and `FERROWARDEN_AUDIT_READER_SECRET_ACCESS_KEY`, or their `_FILE` forms. Never an argument, which other users of the machine could see. The reader needs `ListBucket` on the prefix and `GetObject` (the policies above). The store's certificate is always verified.
- **Journals.** Every start of an install continues one journal, named by its id (`journal_id`, in the object keys). The tool checks every journal it finds; `--journal ID` picks one.

`verify` prints, for each journal, how many segments and records there are, the time span, how the journal ends, and then:

- **Problems** (the journal cannot be trusted as it is; exit status 1): a record that does not link to the one before it (changed, removed or inserted); records missing between two segments; a segment whose name, journal or first record does not fit; a line that is not a record; a cut-off line that no later start reported; an outcome with no intent before it (0.5.0 and earlier also wrote one after an intent whose write had failed, so in a journal of theirs check whether `journal_failed` was reported at that time; later versions write an `event` with the note `"intent":"not_written"` there); an archived copy that differs from the local one, or from another archived copy (changed, or [a restored backup](#after-a-restore)); an object that cannot be decrypted with the identity, that sits under another day than its first record, or whose content does not have the hash in its name; an object under `journal/` that is not an archived segment (a problem of the archive, not of one journal).
- **Notes**: where the chain is checked from when the oldest segments are gone (removed after their retention by a lifecycle rule, or missing: the tool cannot tell which, so look at the date); a segment both archived and still local (an upload whose local delete did not happen; the copies must match); a cut-off line the next start reported (the process stopped during a write); a cut-off line at the very end of what was read, with no later segment to say why: on the newest local segment a write in progress, on the newest archived one (when the local segments are not given) a stop whose start is in the segment not read. Give `--journal-dir` too to have it checked.
- **Outcome unknown**: the changes whose intent was written but whose outcome was not, because the process stopped in between; the next start closed each with an `unknown` record. The change may or may not have been made: check it.
- **Still open at the end**: intents with no outcome yet, in the newest segment. On a running server these are changes in progress; on a stopped one, the next start will close them as unknown.

`--json` prints the same as one JSON object (`ok`; `problems`, those of the archive as a whole; and per journal `journal_id`, `ok`, `segments`, `records`, `first_seq`, `last_seq`, `first_ts`, `last_ts`, `end`, `problems`, `notices`, `outcome_unknown`, `open_at_end`). Exit status: 0 no problem, 1 a problem, 2 a usage or configuration error, 3 a source that could not be read (the listing or an object refused, a store that does not answer).

`show` takes the same sources and prints the records after the same check, oldest first: a table (sequence, time, kind, action, outcome, key, target, verified), or with `--format jsonl` one JSON object per record, with the record's fields and values (read and written again, so not byte for byte the line the chain hashes: for the exact bytes, read the segment by hand, below). Records are printed as they are checked: on exit status 3 (a source that could not be read part way) what was printed is only the start, so check the status before using the output. A problem is reported on standard error and the exit status is 1; every record from the first break on is marked unverified (`VERIFIED NO`, or `"unverified": true` in JSON lines), since what follows a break cannot be told apart from something written in its place. Filters: `--since` and `--until` (an RFC 3339 time, or a `YYYY-MM-DD` day, UTC; `--until` a day includes it), `--action` (repeatable, e.g. `key_create`), `--key` (the agent key's id or name), `--target` (the target's name), `--kind` (`intent`, `outcome`, `unknown`, `event`, `open`, `seal`; repeatable; by default all but `open` and `seal`).

The tool cannot prove that the newest records have not been held back: a host that stopped uploading, or a journal directory copied before its last records, looks like a shorter journal. Compare `last_ts` with when the server last ran, and watch `audit_upload_failed` and `ferrowarden_archive_pending_segments`.

## Reading an archived segment by hand

Download the object with your S3 tool, then decrypt it with the identity:

```sh
# The object's file name, as you downloaded it:
obj='segment-00000000000000000001-....jsonl.age'
age -d -i key.txt "$obj" > segment-00000000000000000001.jsonl
sha384sum segment-00000000000000000001.jsonl   # the hash in the object's name
```

The result is the JSON-lines segment described in [events.md](events.md#the-audit-journal): one record per line (`v`, `seq`, `ts`, `prev`, `kind`, `op`, `event`, `note`). Each record's `prev` is the SHA-384 of the line before it, across segments, so a missing or changed segment breaks the chain. `ferrowarden audit verify` checks that across every object and the local segments.

After segments have been archived, the **local** chain no longer starts at the first record ever written. The start does not check every segment still on the disk: it checks from the newest segment that begins with an `open` record (the last start), linked to the last line of the segment before it, or, when no segment is left before it, to that `open` record's own `prev` (segment 0 is always linked to the fixed start of the chain). A change in an older local segment, for example one of several left by an upload outage, is not found at the start. Checking the complete chain, the archive plus what is local, is what `ferrowarden audit verify` does.

## After a restore

A backup of the `/data` volume holds the journal as it was then. If you put it back, the journal goes on from that point and gives numbers to new records that the archive already has, from the time between the backup and the restore. Nothing is lost: the new segments have other hashes, so they're uploaded beside the old ones. But there are then two journals under one `journal_id` that part at the backup, and `ferrowarden audit verify` reports that as a problem (a copy that differs, a chain that doesn't hold), because it can't tell a restore from tampering.

To keep the archive clean, start a new journal after a restore. With Ferrowarden stopped, move the restored journal directory (`/data/audit` by default) aside, and don't put it back. The next start makes a new journal with its own `journal_id`. What was in the directory is in the archive, except the segments that weren't uploaded yet at the time of the backup: keep the directory you moved, so that they can be checked with `--journal-dir`. Write down when you restored, and from which backup: the old journal ends there with no `seal`, and nothing in it says why.

If you've already started with the restored directory, do the same now. The reports of that `journal_id` stay as they are; the new journal is checked on its own (`--journal ID`).

## When it fails

A failed upload (the store unreachable or refusing, a bad certificate, a wrong credential, a bucket without Object Lock, a segment that cannot be read or deleted) is never silent:

- the log has a warning (`the audit archive could not upload`), naming the segment and what the store answered (its status and error code, never a request detail);
- an `audit_upload_failed` event ([events.md](events.md)) with `error`, `pending` and `failures`, at most once a minute, and a `system` [notification](notifications.md) (high priority);
- `ferrowarden_archive_failures_total`, `ferrowarden_archive_failing` and `ferrowarden_archive_pending_segments` ([metrics.md](metrics.md)): alert when `ferrowarden_archive_failing` stays 1;
- `archive` in `GET /v1/admin/status` and an "Audit archive" row on the admin UI's status page: `failing`, `pending`, `uploaded`, `failures`, `object_lock` and `last_upload`.

Nothing is refused and nothing is lost: the segments stay on the disk and are tried again. While the store is down they pile up on the disk, and `audit.journal_warn_bytes` still warns when all segments together pass it.

The counters (`uploaded`, `failures`) and `last_upload` are since the start; they are not stored.
