#Requires -Version 7
# scripts/dev-setup.ps1
#
# Windows PowerShell equivalent of scripts/dev-setup.sh
# Full automated dev/test environment setup for Ferrowarden.
# Run once on a fresh checkout (or after wiping test data).
#
# What this script does:
#   1. Generates secrets (master password, admin key) if they don't exist
#   2. Starts Vaultwarden with signups enabled
#   3. Runs vault-setup: registers the Vaultwarden account (and a second one
#      that owns the restricted organisation) and writes
#      bw_client_id + bw_client_secret to secrets-test\
#   4. Disables Vaultwarden signups
#   5. Runs vault-seeder: populates the vault with test credentials, among them
#      the two SSH keys (test_ssh_read_key, test_ssh_write_key) that step 1
#      generates for the SSH target
#   6. Starts the full test stack: mock-api, ssh-target (a real sshd with the
#      real ferrowarden-exec, for tests/ssh.rs) and three Ferrowarden instances (the
#      native vault backend, docs/native-vault.md): the default one on port
#      3000, one with vault.allow_cards = true on port 3002 for the card
#      tests (docs/approvals.md, "Cards: every use"), and one with
#      vault.allow_hidden_passwords = true on port 3004 (docs/native-vault.md,
#      "Hidden passwords")
#   7. Creates a test agent key on each, in secrets-test\
#   7c. Adds one local account of the admin UI (ui.local_accounts, on the
#      third instance only) through `ferrowarden ui-account add` inside the
#      container, with a generated password piped on stdin; the name, password
#      and otpauth:// URI go to secrets-test\test_hidden_ui_accounts, never
#      printed
#   8. Writes .env.test with ready-to-use environment variables
#
# Usage:
#   .\scripts\dev-setup.ps1                                       the native stack (above)
#   $env:FERROWARDEN_TEST_KV = 'openbao'; .\scripts\dev-setup.ps1  the KV stack, OpenBao
#   $env:FERROWARDEN_TEST_KV = 'vault';   .\scripts\dev-setup.ps1  the KV stack, HashiCorp Vault
#
# Environment (all optional; they reach docker-compose.test.yml):
#   VAULTWARDEN_VERSION  Vaultwarden release to run (default: the one in the
#                        compose file, 1.37.5)
#   TEST_KDF             pbkdf2 (default) or argon2id: the KDF the test accounts
#                        are registered with (64 MiB, 3 iterations, parallelism 4)
#   FERROWARDEN_TEST_KV  openbao or vault: bring up the KV stack instead of the
#                        native one (docs/kv-backend.md, docs/cicd.md). Unset:
#                        the native stack, exactly as above.
#
# The KV stack (FERROWARDEN_TEST_KV set) needs no Vaultwarden. It generates the
# admin key, the notifier token and the metrics token if they are missing,
# starts kv-server (OpenBao 2.7.3 or HashiCorp Vault 2.2.1: server mode, TLS
# from the internal CA), runs kv-seed-prep and kv-setup (init and unseal, KV v2, AppRole,
# userpass, the documented policies (read-only, and with the write section for
# agents/managed/), the role and the seed credentials;
# it writes kv_root_token and kv_unseal_key, mode 600, kv_role_id and
# kv_secret_id to secrets-test\), starts mock-api and ferrowarden-kv (AppRole),
# creates its agent key (secrets-test	est_kv_agent_key) and adds the
# FERROWARDEN_TEST_KV_* lines to .env.test (the native lines stay). Then run the
# suites with $env:FERROWARDEN_TEST_BACKEND = 'kv'.
#
# The test stack is a Compose project of its own (`name: ferrowarden-test` in
# docker-compose.test.yml) with its own secrets directory, secrets-test\. It
# never touches the production stack's containers, volumes or secrets\.
#
# To reset and start over (`down -v` deletes the test stack's volumes):
#   docker compose -f docker-compose.test.yml down -v
#   Remove-Item secrets-test\bw_client_id, secrets-test\bw_client_secret, secrets-test\test_agent_key, secrets-test\test_cards_agent_key, secrets-test\test_hidden_agent_key, secrets-test\test_approvers, secrets-test\test_cards_approvers, secrets-test\test_hidden_approvers, secrets-test\test_hidden_ui_accounts -ErrorAction SilentlyContinue
#   Remove-Item secrets-test\test_ssh_read_key, secrets-test\test_ssh_read_key.pub, secrets-test\test_ssh_write_key, secrets-test\test_ssh_write_key.pub, secrets-test\test_install_key, secrets-test\test_install_key.pub -ErrorAction SilentlyContinue
#   Remove-Item secrets-test\archive_* -ErrorAction SilentlyContinue
#   Remove-Item secrets-test\kv_root_token, secrets-test\kv_unseal_key, secrets-test\kv_role_id, secrets-test\kv_secret_id, secrets-test\kv_ca.crt, secrets-test\test_kv_agent_key, secrets-test\test_kv_approvers, secrets-test\test_kv_ui_users, secrets-test\kv_ui_mfa_method -ErrorAction SilentlyContinue
#   .\scripts\dev-setup.ps1
# (A server that is reset has new keys, so the KV stack's files go with the
# same `down -v`.)

$ErrorActionPreference = 'Stop'

# Always operate from the repository root, whatever directory the script was
# started from, and keep .NET's working directory in step with PowerShell's.
# .NET file APIs ([IO.File], [IO.Path]::GetFullPath) resolve relative paths
# against the process directory, not PowerShell's location, so without this
# a run started elsewhere could check one secrets-test\ folder and write another.
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $repoRoot
[System.Environment]::CurrentDirectory = $repoRoot

$secretsDir = Join-Path $repoRoot 'secrets-test'
$ferroUrl   = if ($env:FERROWARDEN_URL) { $env:FERROWARDEN_URL } else { 'http://localhost:3000' }
$uiUrl      = if ($env:FERROWARDEN_UI_URL) { $env:FERROWARDEN_UI_URL } else { 'http://localhost:3001' }
$metricsUrl = if ($env:FERROWARDEN_METRICS_URL) { $env:FERROWARDEN_METRICS_URL } else { 'http://localhost:9095' }
# The second instance, with cards switched on.
$cardsUrl        = if ($env:FERROWARDEN_CARDS_URL) { $env:FERROWARDEN_CARDS_URL } else { 'http://localhost:3002' }
$cardsUiUrl      = if ($env:FERROWARDEN_CARDS_UI_URL) { $env:FERROWARDEN_CARDS_UI_URL } else { 'http://localhost:3003' }
$cardsMetricsUrl = if ($env:FERROWARDEN_CARDS_METRICS_URL) { $env:FERROWARDEN_CARDS_METRICS_URL } else { 'http://localhost:9096' }
# The third instance, with hidden passwords allowed.
$hiddenUrl        = if ($env:FERROWARDEN_HIDDEN_URL) { $env:FERROWARDEN_HIDDEN_URL } else { 'http://localhost:3004' }
$hiddenUiUrl      = if ($env:FERROWARDEN_HIDDEN_UI_URL) { $env:FERROWARDEN_HIDDEN_UI_URL } else { 'http://localhost:3005' }
$hiddenMetricsUrl = if ($env:FERROWARDEN_HIDDEN_METRICS_URL) { $env:FERROWARDEN_HIDDEN_METRICS_URL } else { 'http://localhost:9097' }
$adminKeyFile    = "$secretsDir\ferrowarden_admin_key"
$mockApiUrl      = if ($env:MOCK_API_URL) { $env:MOCK_API_URL } else { 'http://localhost:7777' }

function Write-Step([string]$msg) { Write-Host ""; Write-Host $msg }
function Write-Sub([string]$msg)  { Write-Host "  $msg" }

# Wrapper so every docker compose call uses the same compose file. A native
# command's failure does not stop the script by itself, even with
# $ErrorActionPreference = 'Stop', so the exit code is checked here.
function Invoke-Compose {
    docker compose -f docker-compose.test.yml @args
    if ($LASTEXITCODE -ne 0) {
        # Name the operation only: the arguments can carry secrets (the setup
        # run passes the master password with -e).
        $verbs = 'up','run','build','down','exec','cp','ps','pull','logs','rm','stop','start','restart'
        $verb = @($args | Where-Object { $verbs -contains $_ } | Select-Object -First 1)
        $what = if ($verb) { "docker compose $($verb[0])" } else { 'docker compose' }
        throw "$what failed (exit code $LASTEXITCODE)"
    }
}

# Enrol a pool of test approvers on a running instance, through the CLI inside
# its container (`ferrowarden approver add NAME` prints the otpauth:// URI once,
# on stdout), and write the URIs to $file, one per line. The URIs are secrets:
# they are held in a variable and in that file, and never printed. The pool is
# there because a code works once per approver in each 30-second step: a test
# takes an approver that has not been used in the current step
# (docs/read-write-credentials.md). A file that already holds the pool, for
# approvers the container still has, is kept.
function Add-TestApprovers([string]$service, [string]$file) {
    $count = if ($env:FERROWARDEN_TEST_APPROVERS) { [int]$env:FERROWARDEN_TEST_APPROVERS } else { 12 }
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($file)
    $cli = '/app/ferrowarden'
    $listed = @(docker compose -f docker-compose.test.yml exec -T $service $cli approver list 2>$null |
        Where-Object { $_ -like 'test-approver-*' }).Count
    $kept = if (Test-Path $fullPath) {
        @(Get-Content $fullPath | Where-Object { $_ -like 'otpauth://*' }).Count
    } else { 0 }
    if ($kept -eq $count -and $listed -eq $count) {
        Write-Sub "Skipping: $(Split-Path $file -Leaf) already holds $count approvers"
        return
    }
    # Invalidate the old file before the first change on the server: an
    # interrupted run must not leave URIs that the next run takes as current.
    Remove-Item -Force -ErrorAction SilentlyContinue $fullPath
    $uris = New-Object System.Collections.Generic.List[string]
    foreach ($i in 1..$count) {
        $name = "test-approver-$i"
        # An approver of this name from an earlier setup has lost its URI with
        # the file: replace it.
        docker compose -f docker-compose.test.yml exec -T $service $cli approver remove $name *> $null
        $out = docker compose -f docker-compose.test.yml exec -T $service $cli approver add $name 2>$null
        $uri = ($out | Select-Object -First 1)
        if ($LASTEXITCODE -ne 0 -or -not $uri -or -not ($uri.Trim() -like 'otpauth://totp/*')) {
            throw "could not enrol $name on $service (docker compose exec $cli approver add failed)"
        }
        $uris.Add($uri.Trim())
    }
    [System.IO.File]::WriteAllText($fullPath, (($uris -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
    Write-Sub "Enrolled $count test approvers on $service (URIs in $(Split-Path $file -Leaf), not printed)"
}

# Add one local account of the admin UI to a running instance that has
# ui.local_accounts on, through the CLI inside its container: the password is
# generated here and piped on stdin (never an argument), `ui-account add` prints
# the otpauth:// URI once on stdout. $file gets one line: the name, the password
# and the URI, space separated. All of it is secret: held in variables and in
# that file, never printed. A file whose account the container still has is kept.
function Add-TestUiAccount([string]$service, [string]$file) {
    $name = 'test-ui-admin'
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($file)
    $cli = '/app/ferrowarden'
    $listed = @(docker compose -f docker-compose.test.yml exec -T $service $cli ui-account list 2>$null |
        ForEach-Object { ($_ -split "`t")[0].Trim() } | Where-Object { $_ -eq $name }).Count
    $kept = if (Test-Path $fullPath) {
        @(Get-Content $fullPath | Where-Object { $_ -like "$name * otpauth://*" }).Count
    } else { 0 }
    if ($kept -eq 1 -and $listed -eq 1) {
        Write-Sub "Skipping: $(Split-Path $file -Leaf) already holds the account"
        return
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $fullPath
    $pw = New-RandomToken 32
    # An account of this name from an earlier setup has lost its password and
    # URI with the file: replace it.
    docker compose -f docker-compose.test.yml exec -T $service $cli ui-account remove $name *> $null
    $out = $pw | docker compose -f docker-compose.test.yml exec -T $service $cli ui-account add $name 2>$null
    $uri = ($out | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or -not $uri -or -not ($uri.Trim() -like 'otpauth://totp/*')) {
        throw "could not add the local account on $service (docker compose exec $cli ui-account add failed)"
    }
    [System.IO.File]::WriteAllText($fullPath, "$name $pw $($uri.Trim())`n", [System.Text.UTF8Encoding]::new($false))
    Write-Sub "Added the local account $name on $service (name, password and URI in $(Split-Path $file -Leaf), not printed)"
}

# Write a file as UTF-8 without BOM and without a trailing newline.
# Docker reads secrets with cat, so a trailing newline would break the value.
function Write-Secret([string]$path, [string]$value) {
    # Resolve with PowerShell's path rules, not .NET's process directory.
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
    [System.IO.File]::WriteAllText($fullPath, $value, [System.Text.UTF8Encoding]::new($false))
}

# Generate a cryptographically random alphanumeric token of the given length.
function New-RandomToken([int]$length = 48) {
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'.ToCharArray()
    $rng   = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf   = [byte[]]::new(1)
    -join (1..$length | ForEach-Object {
        $rng.GetBytes($buf)
        $chars[$buf[0] % $chars.Length]
    })
}

Write-Host '=================================================='
Write-Host ' Ferrowarden Dev Environment Setup (Windows)'
Write-Host '=================================================='

# ── Check prerequisites ───────────────────────────────────────────────────────

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error 'docker is not installed or not on PATH'; exit 1
}
docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error 'docker compose (v2) is required'; exit 1
}

New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null
New-Item -ItemType Directory -Force -Path '.\certs'   | Out-Null

# The SSH keys of the SSH target (docker/ssh-target.Dockerfile): an ed25519 key
# pair for the read user and one for the write user, made once so that no key
# is a literal anywhere in the repository. The private halves go into the
# vault as the items `test_ssh_read_key` and `test_ssh_write_key` (the native
# stack: tests/seed/credentials.json; the KV stack: tests/seed/kv.json, which
# kv-setup fills from these files), the second one marked as a write key; the
# public halves go to the ssh-target container. Test fixtures: the keys open a
# container of the test stack and nothing else. ssh-keygen is the OpenSSH
# client's (Windows ships it; so does Git for Windows).
function New-SshTestKeys {
    foreach ($kind in 'read', 'write') {
        $keyFile = "$secretsDir\test_ssh_${kind}_key"
        # Both files, and neither empty (an interrupted run can leave one so):
        # anything else is made again, as dev-setup.sh does.
        $complete = (Test-Path $keyFile -PathType Leaf) -and ((Get-Item $keyFile).Length -gt 0) -and
            (Test-Path "$keyFile.pub" -PathType Leaf) -and ((Get-Item "$keyFile.pub").Length -gt 0)
        if (-not $complete) {
            Remove-Item -Force -ErrorAction SilentlyContinue $keyFile, "$keyFile.pub"
            $keygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
            if (-not $keygen) {
                Write-Error 'ssh-keygen not found (install the OpenSSH client, or Git for Windows)'; exit 1
            }
            # An empty passphrase is given as `""` on the command line of the
            # child process, which is how Windows passes an empty argument.
            $keygenProc = Start-Process -FilePath $keygen.Source -NoNewWindow -Wait -PassThru -ArgumentList @(
                '-q', '-t', 'ed25519', '-N', '""', '-C', "ferrowarden-test-ssh-$kind", '-f', "`"$keyFile`"")
            if ($keygenProc.ExitCode -ne 0 -or -not (Test-Path $keyFile) -or -not (Test-Path "$keyFile.pub") -or
                (Get-Item $keyFile).Length -eq 0 -or (Get-Item "$keyFile.pub").Length -eq 0) {
                throw "ssh-keygen failed to generate test_ssh_${kind}_key (exit code $($keygenProc.ExitCode))"
            }
            Write-Sub "Generated: test_ssh_${kind}_key, test_ssh_${kind}_key.pub"
        } else {
            Write-Sub "Skipping: test_ssh_${kind}_key already exists"
        }
    }
    New-InstallKey
}

# The ML-DSA-87 key pair of the SSH target's installer (#18): Ferrowarden signs
# install tickets with the private key, `ferrowarden-install` on the target
# checks them with the public one. Made by a container of the setup image
# (docker/gen-install-key.js), because Node's crypto has ML-DSA-87 and the
# OpenSSL of the host may not; kept once made. A test fixture, like the SSH keys.
function New-InstallKey {
    Invoke-Compose --profile setup run --rm install-key-gen
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path "$secretsDir\test_install_key.pub") -or
        (Get-Item "$secretsDir\test_install_key.pub").Length -eq 0) {
        throw 'install-key-gen failed to make test_install_key'
    }
}

# The secrets of the audit archive (#35, docs/audit-archive.md), made once: the
# three identities of the archive store (admin makes the bucket, writer is what
# Ferrowarden uploads with, reader is what the end-to-end test reads with: an
# access key id and a secret key each), the store's identity file
# (secrets-test\archive_s3.json, which seaweedfs reads), and the age identity
# (post-quantum, `age-keygen`) with its recipients file. Ferrowarden gets the
# writer's pair and the recipients; the age identity never leaves secrets-test.
# Test fixtures; the secret gate checks for the writer's secret key and the age
# identity.
function New-ArchiveSecrets {
    $pairs = @(
        @('archive_admin_access_key_id', 20), @('archive_admin_secret_access_key', 40),
        @('archive_reader_access_key_id', 20), @('archive_reader_secret_access_key', 40),
        @('archive_s3_access_key_id', 20), @('archive_s3_secret_access_key', 40)
    )
    foreach ($p in $pairs) {
        $f = "$secretsDir\$($p[0])"
        if (-not (Test-Path $f) -or (Get-Item $f).Length -eq 0) {
            Write-Secret $f (New-RandomToken $p[1])
            Write-Sub "Generated: $($p[0])"
        } else {
            Write-Sub "Skipping: $($p[0]) already exists"
        }
    }
    $read = { param($n) ([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath("$secretsDir\$n"))).Trim() }
    $bucket = 'ferrowarden-audit'
    $identity = {
        param($name, $idFile, $keyFile, $actions)
        [ordered]@{
            name        = $name
            credentials = @([ordered]@{ accessKey = (& $read $idFile); secretKey = (& $read $keyFile) })
            actions     = @($actions)
        }
    }
    $config = [ordered]@{ identities = @(
        (& $identity 'admin' 'archive_admin_access_key_id' 'archive_admin_secret_access_key' @('Admin', 'Read', 'Write', 'List', 'Tagging')),
        # The writer may add objects to the bucket, with a retention (seaweedfs
        # refuses an upload that carries Object Lock headers without
        # PutObjectRetention), and nothing else: no Read, no List, no Admin.
        (& $identity 'writer' 'archive_s3_access_key_id' 'archive_s3_secret_access_key' @("Write:$bucket", "PutObjectRetention:$bucket")),
        (& $identity 'reader' 'archive_reader_access_key_id' 'archive_reader_secret_access_key' @("Read:$bucket", "List:$bucket", "GetObjectRetention:$bucket"))
    ) }
    # Written in place, so that a running seaweedfs keeps its mount of the file.
    Write-Secret "$secretsDir\archive_s3.json" (($config | ConvertTo-Json -Depth 6) + "`n")
    # The identity is made only when there is none (an existing, non-empty one
    # is never touched, let alone deleted before a new one is written), and the
    # recipients file is derived from it (`-y`) when it is missing or empty.
    # Both by stock age-keygen in a container of the age tools image. It prints
    # the public key on stderr: shown only on a failure.
    $nonEmpty = { param($n) (Test-Path "$secretsDir\$n") -and ((Get-Item "$secretsDir\$n").Length -gt 0) }
    if (-not (& $nonEmpty 'archive_age_identity')) {
        # Made in a file of its own and moved into place only once age-keygen
        # has succeeded, so that a failure leaves nothing half-written.
        Remove-Item "$secretsDir\archive_age_identity.new" -ErrorAction SilentlyContinue
        $out = docker compose -f docker-compose.test.yml --profile setup run --rm archive-keygen -pq -o /secrets/archive_age_identity.new 2>&1
        if ($LASTEXITCODE -ne 0) {
            $out | Write-Host
            Remove-Item "$secretsDir\archive_age_identity.new" -ErrorAction SilentlyContinue
            throw 'age-keygen could not make the archive age identity'
        }
        # A recipients file of an identity that is gone does not fit the new
        # one: invalidated before the new identity is installed, derived from
        # it below.
        Remove-Item "$secretsDir\archive_age_recipients", "$secretsDir\archive_age_identity" -ErrorAction SilentlyContinue
        Move-Item -Force "$secretsDir\archive_age_identity.new" "$secretsDir\archive_age_identity"
        Write-Sub 'Generated: archive_age_identity'
    } else {
        Write-Sub 'Skipping: archive_age_identity already exists'
    }
    if (-not (& $nonEmpty 'archive_age_recipients')) {
        # Derived into a file of its own, then moved into place.
        Remove-Item "$secretsDir\archive_age_recipients", "$secretsDir\archive_age_recipients.new" -ErrorAction SilentlyContinue
        try {
            Invoke-Compose --profile setup run --rm archive-keygen -y -o /secrets/archive_age_recipients.new /secrets/archive_age_identity
        } catch {
            Remove-Item "$secretsDir\archive_age_recipients.new" -ErrorAction SilentlyContinue
            throw
        }
        Move-Item -Force "$secretsDir\archive_age_recipients.new" "$secretsDir\archive_age_recipients"
        Write-Sub 'Generated: archive_age_recipients'
    } else {
        Write-Sub 'Skipping: archive_age_recipients already exists'
    }
    # Rewritten by this script (same bytes), so that Docker Desktop, which
    # keeps the mode a container gave a bind-mounted file, makes them readable
    # to Ferrowarden's user and to the age container. A disposable test key.
    foreach ($n in 'archive_age_recipients', 'archive_age_identity') {
        $c = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath("$secretsDir\$n"))
        Write-Secret "$secretsDir\$n.tmp" $c
        Move-Item -Force "$secretsDir\$n.tmp" "$secretsDir\$n"
    }
}

# The internal CA of an existing test stack was made with the names the stack
# had then, and keeps a name it does not permit out of the certificates until
# the next CA (docs/tls.md): the audit archive's store, `seaweedfs`, would never
# get a certificate that its clients accept, and its healthcheck would fail
# without saying why. Say so here, before anything is started. Nothing is
# deleted.
function Test-InternalPkiNames {
    $vol = 'ferrowarden-test_internal-pki'
    docker volume inspect $vol *> $null
    if ($LASTEXITCODE -ne 0) { return }
    $line = Select-String -Path 'docker-compose.test.yml' -Pattern '^\s*image:\s*(chrislusf/seaweedfs\S*)' | Select-Object -First 1
    if (-not $line) { return }
    $image = $line.Matches[0].Groups[1].Value
    $sans = docker run --rm --network none --entrypoint cat -v "${vol}:/pki:ro" $image /pki/vaultwarden.sans 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $sans -or ($sans -match 'DNS:seaweedfs')) { return }
    Write-Host "ERROR: this test stack's internal CA (volume $vol) was made before the audit" -ForegroundColor Red
    Write-Host "archive's store existed and does not permit the name seaweedfs, so the store"
    Write-Host "cannot get a certificate that its clients accept (the certificate's names are"
    Write-Host "$sans)."
    Write-Host 'Reset the test stack and run this script again (this deletes the stack''s volumes):'
    Write-Host '  docker compose -f docker-compose.test.yml --profile setup down -v'
    exit 1
}

# ── The KV stack (FERROWARDEN_TEST_KV=openbao|vault) ─────────────────────────
# A second way to run the suites (docs/kv-backend.md, docs/cicd.md): the KV
# backend against a real OpenBao or HashiCorp Vault server. It needs no
# Vaultwarden. Nothing of the native stack runs.

if ($env:FERROWARDEN_TEST_KV) {
    $kvFlavour = $env:FERROWARDEN_TEST_KV
    # The image is set for both flavours, so that a value left in the caller's
    # environment cannot pick the wrong server; the caller's own value (or its
    # absence) is put back by the `finally` that closes this block.
    $callerKvImage = $env:KV_SERVER_IMAGE
    try {
    switch ($kvFlavour) {
        'openbao' { $env:KV_SERVER_IMAGE = 'openbao/openbao:2.7.3' }
        'vault'   { $env:KV_SERVER_IMAGE = 'hashicorp/vault:2.2.1' }
        default   { Write-Error "FERROWARDEN_TEST_KV must be openbao or vault, not '$kvFlavour'"; exit 1 }
    }
    $kvUrl        = if ($env:FERROWARDEN_KV_URL) { $env:FERROWARDEN_KV_URL } else { 'http://localhost:3006' }
    $kvUiUrl      = if ($env:FERROWARDEN_KV_UI_URL) { $env:FERROWARDEN_KV_UI_URL } else { 'http://localhost:3007' }
    $kvMetricsUrl = if ($env:FERROWARDEN_KV_METRICS_URL) { $env:FERROWARDEN_KV_METRICS_URL } else { 'http://localhost:9098' }
    $kvServerAddr = if ($env:FERROWARDEN_KV_SERVER_ADDR) { $env:FERROWARDEN_KV_SERVER_ADDR } else { '127.0.0.1:8200' }

    Write-Step '[1/5] Generating secrets...'
    foreach ($spec in @(@('ferrowarden_admin_key', 48), @('notify_webhook_token', 40), @('metrics_token', 40))) {
        $file = Join-Path $secretsDir $spec[0]
        if (-not (Test-Path $file)) {
            Write-Secret $file (New-RandomToken $spec[1])
            Write-Sub "Generated: $($spec[0])"
        } else {
            Write-Sub "Skipping: $($spec[0]) already exists"
        }
    }

    New-SshTestKeys

    Write-Step '[2/5] Building the images...'
    Invoke-Compose --profile setup build kv-seed-prep ferrowarden-kv mock-api ssh-target

    Write-Step "[3/5] Starting the KV server ($kvFlavour) and configuring it..."
    Invoke-Compose up -d kv-server
    Invoke-Compose run --rm kv-setup
    # Docker Desktop keeps the owner and mode a container gave a bind-mounted
    # file: kv-setup wrote the role ID and the secret ID as UID 1000 with mode
    # 600, which the ferrowarden-kv container (UID 999) cannot read. Rewrite
    # them from Windows (same bytes). The root token and the unseal key are
    # not touched.
    foreach ($name in 'kv_role_id', 'kv_secret_id') {
        $path = Join-Path $secretsDir $name
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $tmp = "$path.tmp"
        [System.IO.File]::WriteAllBytes($tmp, $bytes)
        Move-Item -Force $tmp $path
    }

    Write-Step '[4/5] Starting mock-api, ssh-target and ferrowarden-kv...'
    # The SSH target is recreated, so that it has the keys of this run; its
    # healthcheck waits for sshd.
    Invoke-Compose up -d --force-recreate --wait ssh-target
    Invoke-Compose up -d mock-api ferrowarden-kv
    $adminKey = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($adminKeyFile))
    Write-Sub 'Waiting for ferrowarden-kv to sign in and start accepting requests...'
    # 90 s of wall clock; each request is bounded too, so one that hangs
    # cannot stall the wait.
    $deadline = (Get-Date).AddSeconds(90)
    $ready    = $false
    while (-not $ready -and (Get-Date) -lt $deadline) {
        try {
            $null = Invoke-RestMethod "$kvUrl/v1/admin/status" `
                -Headers @{ 'X-Admin-Key' = $adminKey } `
                -TimeoutSec 5 `
                -ErrorAction Stop
            $ready = $true
        } catch {
            Start-Sleep 3
        }
    }
    if (-not $ready) {
        # Write-Host, not Write-Error: under $ErrorActionPreference = 'Stop' that
        # would end the script before the logs are shown.
        Write-Host ''
        Write-Host 'ERROR: ferrowarden-kv did not become ready within 90s' -ForegroundColor Red
        Invoke-Compose logs ferrowarden-kv
        exit 1
    }
    Write-Sub 'Stack is healthy.'

    Write-Step '[5/5] Creating the KV test agent key and writing .env.test...'
    $kvKeyFile = "$secretsDir\test_kv_agent_key"
    try {
        $resp = Invoke-RestMethod "$kvUrl/v1/admin/keys" `
            -Method POST `
            -Headers @{ 'X-Admin-Key' = $adminKey; 'Content-Type' = 'application/json' } `
            -Body '{"name":"integration-test-kv-agent","credentials":["*"],"methods":["*"]}' `
            -ErrorAction Stop
        $kvKeyVal = $resp.token
    } catch {
        Write-Error "Failed to create the agent key at ${kvUrl}: $_"
        exit 1
    }
    if (-not $kvKeyVal) { Write-Error 'The agent key is empty'; exit 1 }
    Write-Secret $kvKeyFile $kvKeyVal
    Write-Sub "Agent key written to $kvKeyFile"

    # The KV backend has no admin UI sign-in yet (#75 part 2), so the CLI is
    # how it gets its approvers: the tests approve with their codes.
    Add-TestApprovers 'ferrowarden-kv' "$secretsDir\test_kv_approvers"

    # .env.test: the KV lines sit between two markers. A file that is there
    # (the native stack's) keeps its other lines; one that is not gets the
    # lines every suite needs. LF line endings: the file is sourced by sh.
    $kvBlock = @(
        "# --- KV backend (FERROWARDEN_TEST_BACKEND=kv): written by scripts\dev-setup.ps1, FERROWARDEN_TEST_KV=$kvFlavour",
        "FERROWARDEN_TEST_KV_URL=$kvUrl",
        "FERROWARDEN_TEST_KV_UI_URL=$kvUiUrl",
        "FERROWARDEN_TEST_KV_AGENT_KEY=$($kvKeyVal.Trim())",
        "FERROWARDEN_TEST_KV_METRICS_URL=$kvMetricsUrl",
        "FERROWARDEN_TEST_KV_FLAVOUR=$kvFlavour",
        "FERROWARDEN_TEST_KV_SERVER_ADDR=$kvServerAddr",
        'FERROWARDEN_TEST_KV_APPROVERS_FILE=secrets-test/test_kv_approvers',
        'FERROWARDEN_TEST_KV_UI_USERS_FILE=secrets-test/test_kv_ui_users',
        '# --- end KV backend'
    ) -join "`n"
    $envPath = [System.IO.Path]::GetFullPath('.env.test')
    if (Test-Path $envPath) {
        $existing = [System.IO.File]::ReadAllText($envPath) -replace "`r`n", "`n"
        $existing = [regex]::Replace($existing, '(?s)# --- KV backend.*?# --- end KV backend\n?', '')
        # The lines both stacks share are set from this run's secrets, so that a
        # stale value cannot survive; the native-only lines stay as they are.
        $shared = [ordered]@{
            'FERROWARDEN_INTEGRATION'        = '1'
            'FERROWARDEN_TEST_ADMIN_KEY'     = $adminKey.Trim()
            'FERROWARDEN_TEST_NOTIFY_TOKEN'  = (Get-Content -Raw "$secretsDir\notify_webhook_token").Trim()
            'FERROWARDEN_TEST_METRICS_TOKEN' = (Get-Content -Raw "$secretsDir\metrics_token").Trim()
            'MOCK_API_URL'                   = $mockApiUrl
        }
        $existing = $existing.TrimEnd("`n") + "`n"
        foreach ($key in $shared.Keys) {
            $line = "$key=$($shared[$key])"
            $pattern = "(?m)^$([regex]::Escape($key))=.*$"
            if ([regex]::IsMatch($existing, $pattern)) {
                $existing = [regex]::Replace($existing, $pattern, { param($m) $line })
            } else {
                $existing += "$line`n"
            }
        }
        $envContent = $existing.TrimEnd("`n") + "`n" + $kvBlock + "`n"
    } else {
        $envContent = @(
            '# Auto-generated by scripts\dev-setup.ps1 (the KV stack)',
            '# Load before running the integration tests:',
            '#   scripts\load-env.ps1; $env:FERROWARDEN_TEST_BACKEND = ''kv''; cargo test --test integration -- --test-threads=1',
            '',
            'FERROWARDEN_INTEGRATION=1',
            "FERROWARDEN_TEST_ADMIN_KEY=$($adminKey.Trim())",
            "FERROWARDEN_TEST_NOTIFY_TOKEN=$((Get-Content -Raw "$secretsDir\notify_webhook_token").Trim())",
            "FERROWARDEN_TEST_METRICS_TOKEN=$((Get-Content -Raw "$secretsDir\metrics_token").Trim())",
            "MOCK_API_URL=$mockApiUrl",
            $kvBlock
        ) -join "`n"
        $envContent += "`n"
    }
    [System.IO.File]::WriteAllText($envPath, $envContent, [System.Text.UTF8Encoding]::new($false))

    Write-Host ''
    Write-Host '=================================================='
    Write-Host " KV stack ready ($kvFlavour)."
    Write-Host '=================================================='
    Write-Host ''
    Invoke-Compose ps
    Write-Host ''
    Write-Host 'To run the suites against it:'
    Write-Host '  scripts\load-env.ps1'
    Write-Host '  $env:FERROWARDEN_TEST_BACKEND = ''kv'''
    Write-Host '  cargo +stable-x86_64-pc-windows-msvc test --test integration --test mcp -- --test-threads=1'
    Write-Host ''
    Write-Host 'To reset the test stack (down -v deletes the test stack volumes):'
    Write-Host '  docker compose -f docker-compose.test.yml down -v'
    Write-Host '  Remove-Item secrets-test\kv_root_token, secrets-test\kv_unseal_key, secrets-test\kv_role_id, secrets-test\kv_secret_id, secrets-test\kv_ca.crt, secrets-test\test_kv_agent_key, secrets-test\test_kv_approvers, secrets-test\test_kv_ui_users, secrets-test\kv_ui_mfa_method -ErrorAction SilentlyContinue'
    exit 0
    } finally {
        if ($null -eq $callerKvImage) { Remove-Item Env:KV_SERVER_IMAGE -ErrorAction SilentlyContinue }
        else { $env:KV_SERVER_IMAGE = $callerKvImage }
    }
}

# ── Generate secrets (if not already present) ────────────────────────────────

Test-InternalPkiNames

Write-Step '[1/7] Generating secrets...'

$masterPwFile = "$secretsDir\bw_master_password"
if (-not (Test-Path $masterPwFile)) {
    # Fixed test password — intentional. This protects only fake credentials.
    # Never use in production.
    Write-Secret $masterPwFile 'ferrowarden-test-master-pw'
    Write-Sub 'Generated: bw_master_password (test fixture — intentionally simple)'
} else {
    Write-Sub 'Skipping: bw_master_password already exists'
}

$adminKeyFile = "$secretsDir\ferrowarden_admin_key"
if (-not (Test-Path $adminKeyFile)) {
    Write-Secret $adminKeyFile (New-RandomToken 48)
    Write-Sub 'Generated: ferrowarden_admin_key'
} else {
    Write-Sub 'Skipping: ferrowarden_admin_key already exists'
}

# Bearer token for the notifier's webhook to the mock API's notification sink
# (docker-compose.test.yml). Test fixture; the secret gate checks for it.
$notifyTokenFile = "$secretsDir\notify_webhook_token"
if (-not (Test-Path $notifyTokenFile)) {
    Write-Secret $notifyTokenFile (New-RandomToken 40)
    Write-Sub 'Generated: notify_webhook_token'
} else {
    Write-Sub 'Skipping: notify_webhook_token already exists'
}

# Bearer token for the Prometheus metrics listeners of both Ferrowarden
# instances (docs/metrics.md, docker-compose.test.yml). Test fixture; the
# secret gate checks for it, and it must never appear in a scrape.
$metricsTokenFile = "$secretsDir\metrics_token"
if (-not (Test-Path $metricsTokenFile)) {
    Write-Secret $metricsTokenFile (New-RandomToken 40)
    Write-Sub 'Generated: metrics_token'
} else {
    Write-Sub 'Skipping: metrics_token already exists'
}

# The seeded card (tests/seed/credentials.json, `test_card`): a test card
# number that passes the Luhn check and a security code, made here at random
# so that no card value is a literal anywhere in the repository. Test
# fixtures; the secret gate checks for both.
function New-TestCardNumber {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]
    $body = '4' + (-join (1..14 | ForEach-Object { $rng::GetInt32(10) }))
    foreach ($check in 0..9) {
        $candidate = "$body$check"
        $chars = $candidate.ToCharArray()
        [array]::Reverse($chars)
        $sum = 0
        for ($i = 0; $i -lt $chars.Length; $i++) {
            $d = [int][string]$chars[$i]
            if ($i % 2 -eq 1) { $d *= 2; if ($d -gt 9) { $d -= 9 } }
            $sum += $d
        }
        if ($sum % 10 -eq 0) { return $candidate }
    }
}
$cardNumberFile = "$secretsDir\test_card_number"
$cardCodeFile   = "$secretsDir\test_card_code"
if (-not (Test-Path $cardNumberFile) -or -not (Test-Path $cardCodeFile)) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]
    Write-Secret $cardNumberFile (New-TestCardNumber)
    Write-Secret $cardCodeFile (-join (1..4 | ForEach-Object { $rng::GetInt32(10) }))
    Write-Sub 'Generated: test_card_number, test_card_code'
} else {
    Write-Sub 'Skipping: test_card_number and test_card_code already exist'
}

New-SshTestKeys
New-ArchiveSecrets

# ── Generate self-signed TLS certificate (if not already present) ────────────

Write-Step '[1b/7] Generating TLS certificate...'

$certPath = '.\certs\server.crt'
$keyPath  = '.\certs\server.key'

if (-not (Test-Path $certPath) -or -not (Test-Path $keyPath)) {
    $openssl = Get-Command openssl -ErrorAction SilentlyContinue
    if ($openssl) {
        # -subj with a forward-slash subject works on Windows openssl too.
        # Redirect stderr to suppress the "Generating key" noise.
        # EC P-256 (not Ed25519): Windows Schannel — used by curl.exe and
        # PowerShell — cannot validate Ed25519 certificates. The SAN is required
        # by most modern clients; CN alone is ignored.
        & openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 `
            -keyout $keyPath -out $certPath `
            -days 365 -nodes `
            -subj '/CN=ferrowarden-test' `
            -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' 2>$null
        if ($LASTEXITCODE -ne 0) {
            throw "openssl failed to generate the TLS certificate (exit code $LASTEXITCODE)"
        }
        Write-Sub 'Generated: certs/server.crt + certs/server.key (self-signed, 1 year)'
        Write-Sub 'NOTE: Import certs/server.crt into your HTTP client to skip cert errors.'
    } else {
        Write-Sub 'WARNING: openssl not found (install Git for Windows to get it).'
        Write-Sub 'TLS cert generation skipped — generate manually if needed.'
    }
} else {
    Write-Sub 'Skipping: certs/server.crt and certs/server.key already exist'
}

# ── Build the images ─────────────────────────────────────────────────────────
# Explicitly, so a stale image from an earlier run cannot be reused: Compose
# builds an image only when it is missing.

Write-Step '[1c/7] Building the images...'
Invoke-Compose --profile setup build

# ── Start Vaultwarden with signups enabled ───────────────────────────────────

Write-Step '[2/7] Starting Vaultwarden (signups enabled)...'
$env:VAULTWARDEN_SIGNUPS_ALLOWED = 'true'
Invoke-Compose up -d vaultwarden

# Give Vaultwarden a moment to initialize before the setup container connects
Start-Sleep 3

# ── Run vault-setup (register account + create API key) ──────────────────────

Write-Step '[3/7] Creating Vaultwarden account and API key...'

$masterPw    = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($masterPwFile))
$setupEmail  = if ($env:SETUP_EMAIL) { $env:SETUP_EMAIL } else { 'admin@ferrowarden.test' }

Invoke-Compose run --rm `
    -e "VAULTWARDEN_SIGNUPS_ALLOWED=true" `
    -e "SETUP_EMAIL=$setupEmail" `
    -e "SETUP_MASTER_PASSWORD=$masterPw" `
    vault-setup

Write-Sub 'API credentials written to secrets-test\'

# Docker Desktop keeps the owner and mode a container gave a bind-mounted file:
# vault-setup wrote these two as UID 1000 with mode 600, which the ferrowarden
# containers (UID 999) cannot read. Rewrite them from Windows (same bytes), which
# makes them world-readable like the other test secrets.
foreach ($name in 'bw_client_id', 'bw_client_secret') {
    $path = Join-Path $secretsDir $name
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $tmp = "$path.tmp"
    [System.IO.File]::WriteAllBytes($tmp, $bytes)
    Move-Item -Force $tmp $path
}

# ── Disable Vaultwarden signups ───────────────────────────────────────────────

Write-Step '[4/7] Disabling Vaultwarden signups...'
Invoke-Compose stop vaultwarden
$env:VAULTWARDEN_SIGNUPS_ALLOWED = 'false'
Invoke-Compose up -d vaultwarden
Remove-Item env:VAULTWARDEN_SIGNUPS_ALLOWED -ErrorAction SilentlyContinue
Start-Sleep 2
Write-Sub 'Signups disabled.'

# ── Run vault-seeder ─────────────────────────────────────────────────────────

Write-Step '[5/7] Seeding test credentials...'
$env:TEST_CARD_NUMBER = ([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($cardNumberFile))).Trim()
$env:TEST_CARD_CODE   = ([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($cardCodeFile))).Trim()
# The SSH keys, whole (a private key is a multi-line value; line breaks as
# LF, and the seeder ends it with the line break a key file has).
function Read-SshKeyFile([string]$path) {
    ([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($path))) -replace "`r`n", "`n"
}
$env:TEST_SSH_READ_PRIVATE_KEY  = Read-SshKeyFile "$secretsDir\test_ssh_read_key"
$env:TEST_SSH_READ_PUBLIC_KEY   = (Read-SshKeyFile "$secretsDir\test_ssh_read_key.pub").Trim()
$env:TEST_SSH_WRITE_PRIVATE_KEY = Read-SshKeyFile "$secretsDir\test_ssh_write_key"
$env:TEST_SSH_WRITE_PUBLIC_KEY  = (Read-SshKeyFile "$secretsDir\test_ssh_write_key.pub").Trim()
Invoke-Compose run --rm vault-seeder
Remove-Item env:TEST_CARD_NUMBER, env:TEST_CARD_CODE, env:TEST_SSH_READ_PRIVATE_KEY, env:TEST_SSH_READ_PUBLIC_KEY, env:TEST_SSH_WRITE_PRIVATE_KEY, env:TEST_SSH_WRITE_PUBLIC_KEY -ErrorAction SilentlyContinue

# ── Start the full test stack ────────────────────────────────────────────────

Write-Step '[6/7] Starting full test stack (ferrowarden, ferrowarden-cards, ferrowarden-hidden, mock-api, ssh-target, seaweedfs)...'
# The secret files were written again above, some by rename (a new inode): a
# running container keeps its mount on the old file, so recreate the three
# Ferrowarden services to give them the files as they are now.
Invoke-Compose up -d mock-api
# The SSH target gets the public keys (compose secrets) at its start, so it is
# recreated too; its healthcheck waits for sshd.
Invoke-Compose up -d --force-recreate --wait ssh-target
# The audit archive's store comes with ferrowarden (it depends on archive-setup,
# which makes the bucket with Object Lock once seaweedfs answers). The store is
# recreated as well, to read the identities of this run.
Invoke-Compose up -d --force-recreate seaweedfs
Invoke-Compose up -d --force-recreate ferrowarden ferrowarden-cards ferrowarden-hidden

$adminKey = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($adminKeyFile))
Write-Sub 'Waiting for ferrowarden to unlock and start accepting requests...'
# 90 s of wall clock; each request is bounded too, so one that hangs
# cannot stall the wait.
$deadline = (Get-Date).AddSeconds(90)
$ready    = $false
while (-not $ready -and (Get-Date) -lt $deadline) {
    try {
        $null = Invoke-RestMethod "$ferroUrl/v1/admin/status" `
            -Headers @{ 'X-Admin-Key' = $adminKey } `
            -TimeoutSec 5 `
            -ErrorAction Stop
        $ready = $true
    } catch {
        Start-Sleep 3
    }
}
if (-not $ready) {
    Write-Host ''
    Write-Error 'ferrowarden did not become ready within 90s'
    Invoke-Compose logs ferrowarden
    exit 1
}
Write-Sub 'Waiting for ferrowarden-cards (cards switched on)...'
# 90 s of wall clock; each request is bounded too, so one that hangs
# cannot stall the wait.
$deadline = (Get-Date).AddSeconds(90)
$ready    = $false
while (-not $ready -and (Get-Date) -lt $deadline) {
    try {
        $null = Invoke-RestMethod "$cardsUrl/v1/admin/status" `
            -Headers @{ 'X-Admin-Key' = $adminKey } `
            -TimeoutSec 5 `
            -ErrorAction Stop
        $ready = $true
    } catch {
        Start-Sleep 3
    }
}
if (-not $ready) {
    Write-Host ''
    Write-Error 'ferrowarden-cards did not become ready within 90s'
    Invoke-Compose logs ferrowarden-cards
    exit 1
}
Write-Sub 'Waiting for ferrowarden-hidden (hidden passwords allowed)...'
# 90 s of wall clock; each request is bounded too, so one that hangs
# cannot stall the wait.
$deadline = (Get-Date).AddSeconds(90)
$ready    = $false
while (-not $ready -and (Get-Date) -lt $deadline) {
    try {
        $null = Invoke-RestMethod "$hiddenUrl/v1/admin/status" `
            -Headers @{ 'X-Admin-Key' = $adminKey } `
            -TimeoutSec 5 `
            -ErrorAction Stop
        $ready = $true
    } catch {
        Start-Sleep 3
    }
}
if (-not $ready) {
    Write-Host ''
    Write-Error 'ferrowarden-hidden did not become ready within 90s'
    Invoke-Compose logs ferrowarden-hidden
    exit 1
}
Write-Sub 'Stack is healthy.'

# ── Create test agent key ─────────────────────────────────────────────────────

Write-Step '[7/7] Creating the test agent key...'

function New-AgentKey([string]$url, [string]$file, [string]$body) {
    try {
        $resp = Invoke-RestMethod "$url/v1/admin/keys" `
            -Method POST `
            -Headers @{ 'X-Admin-Key' = $adminKey; 'Content-Type' = 'application/json' } `
            -Body $body `
            -ErrorAction Stop
        Write-Secret $file $resp.token
        Write-Sub "Agent key written to $file"
        return $resp.token
    } catch {
        Write-Warning "Failed to create the agent key at ${url}: $_"
        Write-Warning 'Check logs: docker compose -f docker-compose.test.yml logs ferrowarden'
        return ''
    }
}
$agentKeyVal = New-AgentKey $ferroUrl "$secretsDir\test_agent_key" '{"name":"integration-test-agent","credentials":["*"],"methods":["*"],"create":["agent_*"]}'
# The agent key of the instance with cards on (a key belongs to one instance).
$cardsKeyVal = New-AgentKey $cardsUrl "$secretsDir\test_cards_agent_key" '{"name":"integration-test-cards-agent","credentials":["*"],"methods":["*"]}'
# The agent key of the instance with hidden passwords allowed: the seeded
# hidden-password item only (the mock API's host is the instance's allowed_targets).
$hiddenKeyVal = New-AgentKey $hiddenUrl "$secretsDir\test_hidden_agent_key" '{"name":"integration-test-hidden-agent","credentials":["hidden_password_item"],"methods":["*"]}'
# An empty key would only fail later, in the tests and the secret gate.
if (-not $agentKeyVal -or -not $cardsKeyVal -or -not $hiddenKeyVal) {
    Write-Error 'Could not create every test agent key; see the warnings above'
    exit 1
}

# ── Enrol the test approvers ──────────────────────────────────────────────────
# An approval through the admin API or a notification link needs an approver's
# one-time code (docs/read-write-credentials.md), so every instance gets a pool
# of approvers. The tests read their URIs from these files.

Write-Step '[7b/7] Enrolling the test approvers...'
Add-TestApprovers 'ferrowarden' "$secretsDir\test_approvers"
Add-TestApprovers 'ferrowarden-cards' "$secretsDir\test_cards_approvers"
Add-TestApprovers 'ferrowarden-hidden' "$secretsDir\test_hidden_approvers"

# ── Add the local account of the admin UI ─────────────────────────────────────
# ferrowarden-hidden runs with ui.local_accounts on (docs/admin-ui.md); the
# test_local_ui_* tests sign in with this account.

Write-Step '[7c/7] Adding the local UI account on ferrowarden-hidden...'
Add-TestUiAccount 'ferrowarden-hidden' "$secretsDir\test_hidden_ui_accounts"

# ── Write .env.test ───────────────────────────────────────────────────────────

$envContent = @"
# Auto-generated by scripts\dev-setup.ps1
# Load before running integration tests.
#
# PowerShell:
#   scripts\load-env.ps1; cargo +stable-x86_64-pc-windows-msvc test --test integration -- --test-threads=1
#
# Bash / sh (Linux/Mac):
#   set -a; . ./.env.test; set +a; cargo test --test integration -- --test-threads=1

FERROWARDEN_INTEGRATION=1
FERROWARDEN_TEST_URL=$ferroUrl
FERROWARDEN_TEST_UI_URL=$uiUrl
FERROWARDEN_TEST_ADMIN_KEY=$($adminKey.Trim())
FERROWARDEN_TEST_AGENT_KEY=$($agentKeyVal.Trim())
FERROWARDEN_TEST_NOTIFY_TOKEN=$((Get-Content -Raw $notifyTokenFile).Trim())
FERROWARDEN_TEST_METRICS_URL=$metricsUrl
FERROWARDEN_TEST_METRICS_TOKEN=$((Get-Content -Raw $metricsTokenFile).Trim())
MOCK_API_URL=$mockApiUrl
# The second instance (vault.allow_cards = true), its agent key (the admin key
# and the metrics token are the same) and the seeded card.
FERROWARDEN_TEST_CARDS_URL=$cardsUrl
FERROWARDEN_TEST_CARDS_UI_URL=$cardsUiUrl
FERROWARDEN_TEST_CARDS_AGENT_KEY=$($cardsKeyVal.Trim())
FERROWARDEN_TEST_CARDS_METRICS_URL=$cardsMetricsUrl
# The third instance (vault.allow_hidden_passwords = true) and its agent key
# (the admin key and the metrics token are the same).
FERROWARDEN_TEST_HIDDEN_URL=$hiddenUrl
FERROWARDEN_TEST_HIDDEN_UI_URL=$hiddenUiUrl
FERROWARDEN_TEST_HIDDEN_AGENT_KEY=$($hiddenKeyVal.Trim())
FERROWARDEN_TEST_HIDDEN_METRICS_URL=$hiddenMetricsUrl
FERROWARDEN_TEST_CARD_NUMBER=$(([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($cardNumberFile))).Trim())
FERROWARDEN_TEST_CARD_CODE=$(([System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($cardCodeFile))).Trim())
# The test approvers of each instance: files of otpauth:// URIs, one per line
# (secrets: never printed).
FERROWARDEN_TEST_APPROVERS_FILE=secrets-test/test_approvers
FERROWARDEN_TEST_CARDS_APPROVERS_FILE=secrets-test/test_cards_approvers
FERROWARDEN_TEST_HIDDEN_APPROVERS_FILE=secrets-test/test_hidden_approvers
# The local account of the admin UI on the third instance: one line of the
# name, the password and the otpauth:// URI, space separated (secrets: never
# printed).
FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE=secrets-test/test_hidden_ui_accounts
"@

# The KV stack's lines (scripts\dev-setup.ps1 with FERROWARDEN_TEST_KV), when
# the file has them, are kept.
$envPathNative = [System.IO.Path]::GetFullPath('.env.test')
if (Test-Path $envPathNative) {
    $previous = [System.IO.File]::ReadAllText($envPathNative) -replace "`r`n", "`n"
    $kvKept = [regex]::Match($previous, '(?s)# --- KV backend.*?# --- end KV backend\n?')
    if ($kvKept.Success) { $envContent = $envContent.TrimEnd("`r", "`n") + "`n" + $kvKept.Value }
}

[System.IO.File]::WriteAllText(
    [System.IO.Path]::GetFullPath('.env.test'),
    $envContent,
    [System.Text.UTF8Encoding]::new($false)
)

# ── Done ──────────────────────────────────────────────────────────────────────

Write-Host ''
Write-Host '=================================================='
Write-Host ' Setup complete.'
Write-Host '=================================================='
Write-Host ''
Write-Host 'Services running:'
Invoke-Compose ps
Write-Host ''
Write-Host 'To run the integration tests (including the seed-data checks) and the MCP suite:'
Write-Host '  scripts\load-env.ps1'
Write-Host '  cargo +stable-x86_64-pc-windows-msvc test --test integration --test mcp -- --test-threads=1'
Write-Host ''
Write-Host 'To stop the stack:'
Write-Host '  docker compose -f docker-compose.test.yml down'
Write-Host ''
Write-Host 'To reset everything (down -v deletes the test stack volumes):'
Write-Host '  docker compose -f docker-compose.test.yml down -v'
Write-Host '  Remove-Item secrets-test\bw_client_id, secrets-test\bw_client_secret, secrets-test\test_agent_key, secrets-test\test_cards_agent_key, secrets-test\test_hidden_agent_key, secrets-test\test_approvers, secrets-test\test_cards_approvers, secrets-test\test_hidden_approvers, secrets-test\test_hidden_ui_accounts -ErrorAction SilentlyContinue'
Write-Host '  Remove-Item secrets-test\test_ssh_read_key, secrets-test\test_ssh_read_key.pub, secrets-test\test_ssh_write_key, secrets-test\test_ssh_write_key.pub, secrets-test\test_install_key, secrets-test\test_install_key.pub -ErrorAction SilentlyContinue'
Write-Host '  Remove-Item secrets-test\archive_* -ErrorAction SilentlyContinue'
Write-Host '  .\scripts\dev-setup.ps1'
