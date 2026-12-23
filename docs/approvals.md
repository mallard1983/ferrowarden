# Human approval

Some credentials should not be used without a person saying yes: the Proxmox root token, the firewall, the NAS admin account. You want the agent to **ask**, rather than have blanket access or none at all.

With approval, a request that uses such a credential is **held**. Ferrowarden does not fetch the value from the vault and does not open a connection to the target. It sends you a prompt through your notifier, you approve or deny in the admin web UI, with an **approver's one-time code** through the admin API or the link in the prompt, and the request goes on or is refused. The agent's own key can never decide, and neither can the admin key alone: approving without the admin UI takes an [approver's code](read-write-credentials.md#approvers-and-their-codes). A worked example, one token for reading and one for writing, is in [read-write-credentials.md](read-write-credentials.md).

This page describes what it does, how to turn it on and where it stops. For the API see [api-reference.md](api-reference.md#approvals) and [openapi.yaml](openapi.yaml).

## Contents

- [The approval flow](#the-approval-flow)
- [Two kinds of approval](#two-kinds-of-approval)
- [What a one-request approval shows](#what-a-one-request-approval-shows)
- [Cards: every use](#cards-every-use)
- [SSH commands](#ssh-commands)
- [Which credentials need approval](#which-credentials-need-approval)
- [Write credentials: sessions and the cap on a grant](#write-credentials-sessions-and-the-cap-on-a-grant)
- [What the agent sees](#what-the-agent-sees)
- [Deciding](#deciding)
- [Grants](#grants)
- [Time conditions](#time-conditions)
- [Limits](#limits)
- [The prompt](#the-prompt)
- [Configuration](#configuration)
- [Reverse proxies and timeouts](#reverse-proxies-and-timeouts)
- [Events and metrics](#events-and-metrics)
- [What ends a grant or an approval](#what-ends-a-grant-or-an-approval)
- [What this does not protect against](#what-this-does-not-protect-against)

## The approval flow

One forward request that needs a person's yes, from the agent's request to the target's answer. The gate is the last check of `POST /v1/forward` ([What the agent sees](#what-the-agent-sees) lists the answers, [Deciding](#deciding) the three ways to decide).

![Flowchart of the approval flow. A request whose credential needs approval, after every other check has passed: if a live grant covers this key, these items and this origin, the request goes on, the value is read and sent, and the scrubbed response returns to the agent. Otherwise, if a person denied it within approval.pending_ttl_secs, the answer is 403 approval_denied at once with no new prompt. Otherwise, if the key has too many open or recent approvals, the answer is 429 approval_limit_reached. Otherwise Ferrowarden prompts, if no approval is open yet for this key, origin and items; the notifier pushes the key, credential names, method, host, port, path and link to the approver; the request is held for up to approval.wait_secs with nothing read or sent. If approved (in the admin UI, through the admin API with an approver code, or on the link page) a grant is made, every check runs again and the request goes on. If denied, 403 approval_denied. If nobody decides in time, 403 approval_pending with the approval id; the approval stays open for approval.pending_ttl_secs, and once approved the agent sends the request again and a live grant covers it.](diagrams/approval-flow.svg)

<details>
<summary>The same diagram as Mermaid text</summary>

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant F as Ferrowarden
    participant N as Notifier
    participant H as Approver
    participant T as Target service

    A->>F: POST /v1/forward with a credential that needs approval
    Note over F: every other check has passed.<br/>Nothing is read from the vault, nothing is sent.
    alt a live grant covers this key, these items and this origin
        F->>T: the request goes on: value read, request sent
    else a person denied it within approval.pending_ttl_secs
        F-->>A: 403 approval_denied, at once, with no new prompt
    else this key has too many open or recent approvals
        F-->>A: 429 approval_limit_reached
    else a decision is needed
        opt no approval is open yet for this key, origin and items
            F->>N: prompt: key, credential names, method, host, port, path, link
            N-->>H: push message
        end
        Note over F: the request is held for up to approval.wait_secs
        alt approved while the request waits
            H->>F: approve: in the admin UI (signed in), through the admin API<br/>(admin key, approver name and code) or on the link page (name and code)
            F->>F: a grant for the minutes chosen, then every check runs again
            F->>T: value read now, request sent
            T-->>F: response
            F-->>A: scrubbed response
        else denied while the request waits
            H->>F: deny
            F-->>A: 403 approval_denied
        else nobody decides in time
            F-->>A: 403 approval_pending with the approval id
            Note over F: the approval stays open for approval.pending_ttl_secs
            H->>F: approve, later
            A->>F: the same request again
            F->>T: a live grant covers it now, so it goes on
        end
    end
```

</details>

A card use, an item whose cap is 0, a create and a rotate are approved for **one request** or operation: the approval is used up by it and no grant is made ([Two kinds of approval](#two-kinds-of-approval), [Cards](#cards-every-use)). Who can decide is described at the top of this page and under [Deciding](#deciding).

## Two kinds of approval

The store, the prompt, the limits and the decision routes serve several kinds of approval. Every approval shows its `kind` in the UI, the admin API, events and notifications.

| Kind | What the agent asked | What approving does |
|---|---|---|
| `forward` | to use a credential that needs approval (`POST /v1/forward`) | gives a **grant** to the key, for those credentials and that origin, for the minutes the approver chose |
| `create` | to **create** a credential (`POST /v1/credentials`, [managed-credentials.md](managed-credentials.md)) | allows **exactly one operation**, once: no duration and no grant |
| `rotate` | to **start rotating** a credential's password (`POST /v1/credentials/{name}/rotate`, [managed-credentials.md](managed-credentials.md#rotating-a-credential)) | allows **exactly one operation**, once: no duration and no grant. Committing or aborting that rotation needs no second approval |
| `card_use` | to use a **payment card** in a forward request (only when `vault.allow_cards` is on; [below](#cards-every-use)) | allows **that one request**, as the agent sent it, once: no duration and no grant |
| `ssh_exec` | to run a **command on an SSH target** (`POST /v1/ssh/exec`; [below](#ssh-commands)) | for a **write rule** or a credential that needs approval and whose cap is `0`: allows **that one command**, as the agent sent it, once (no duration, no grant). For a read rule held only by its credentials: gives a **grant** for this key, these credentials, this target and this profile, for the minutes the approver chose. Either way the command then runs |

A `create` approval is identified by a fingerprint of the agent key, the credential `name`, the `username`, the sorted `uris`, `generate` (length and character set) and `approval_required`. It is held, approved or denied like a forward (the same `approval.wait_secs`, `pending_ttl_secs`, denial window, reuse of an open approval, and per-key limits, which count both kinds together). An approved create is **consumed** by the first request that matches it: the one that was waiting, or the agent's identical retry within `approval.pending_ttl_secs`. A `rotate` approval is the same machinery: its fingerprint is made of the agent key, the id and name of the vault item, and the generation options, so an approval for one item, key or set of options cannot be used for another. The rest of this page is about forwards unless it says otherwise; the create and rotate specifics are on [managed-credentials.md](managed-credentials.md#approval).

What a create prompt shows: the key, the credential name, the username, the URIs, the character set and length, whether the new item will need approval too, and the managed collection it goes to. There is no value to show (none has been generated yet) and no method, target or URL. In the admin API the approval has `kind: "create"` and a `create` object instead of `method`, `origin` and `url`. The UI approval page has Approve and Deny only.

A rotate prompt shows the key, the credential name, the managed collection it is in, and the length and character set of the new password. The admin API has `kind: "rotate"` and a `rotate` object (`name`, `collection`, `generate`) instead of `method`, `origin` and `url`; approving it takes the `approver` and `code` and no `minutes`, like a create, and answers `{"status": "approved", "kind": "rotate"}`. In the admin UI the Approvals page also lists the **rotations in progress** (started, not yet committed or aborted) with an **Abort rotation** button, for a rotation whose agent has gone away.

## What a one-request approval shows

An approval that lets **one forward request** through (a card use, or a forward with an effective maximum of `0`) shows the approver that whole request **as the agent wrote it**, with placeholders and never a value: the full URL, every header, the body, and what the request keeps from the answer (its `capture` entries: where from, and as which session). It is on the page of the approval in the admin UI, on the page behind a notification link and in the admin API (`request`), and in no event, notification, metric or log.

- A JSON body is written over several lines for reading. A URL or a body longer than 16 KiB is cut to its first 16 KiB, and the page says in red that it is not all shown, with the whole length and the SHA-384 of the whole text (for a JSON body, of the text as it is laid out on the page). **Approving sends all of it.** Deny a request you cannot judge from what is shown.
- Characters that show nothing, or that change the order of the text around them, are written as their codes (`\u{202e}`), so that a request cannot read as another one than it is. The arguments, the input and the template of an SSH request are treated the same way on the pages.
- The text is the agent's, and can be meant to persuade you. Judge what the request does, not what it says.

An approval that gives a **grant** shows the method and the URL only: it covers any request with those credentials at that target, so one request's headers and body would say nothing about what is approved.

## Cards: every use

Payment cards are different from every other credential, and Ferrowarden treats them that way.

- **Off by default.** Cards are an opt-in for people who let agents make purchases. With `vault.allow_cards` unset (or `false`) a card item is never offered, none of its values is ever read (not even decrypted: only its type is looked at), and every card placeholder is an unknown placeholder. The sync counts the cards it left out under the reason `cards_disabled`. The setting is read **at startup only**: no API, no admin UI control and no runtime switch can change it. Switching cards on means changing the configuration (`FERROWARDEN_VAULT__ALLOW_CARDS=true`) and restarting. When it is on, Ferrowarden logs a warning at startup, records `cards_enabled: true` in the `startup` event, and shows it in `GET /v1/admin/status` and on the admin UI's status page. Without a notifier it also warns that card approvals will only be visible in the admin UI.
- **A human approves every single use.** A forward request that uses any value of a card (`{{vault:NAME:number}}`, `:code`, `:exp_month`, `:exp_year`, `:cardholder`, `:brand`, and also the card's `:notes` or `:field:X`) is held until a person approves **that exact request**. Nothing can switch this off: not the key's policy, not a `ferrowarden_approval` field, not a setting. There is no config option for it.
- **No approval window.** A card approval is the `card_use` kind. It is identified by a fingerprint of the request exactly as the agent sent it: the agent key, the method, the full URL before substitution, the header names and values before substitution, the body before substitution, any `capture` entries and the card items and values used. Change any of them and it is another request that needs its own approval. The approval is **consumed** by the first request that matches it (the one that was held, or the agent's first retry within `approval.pending_ttl_secs`) and **never becomes a grant**. The next use, even of an identical request, asks again. An existing grant, even one for an item with the same name, never covers a card. The approver is shown [the whole request](#what-a-one-request-approval-shows).
- **One approval, one request.** If the request also uses other credentials that need approval, the card approval decides the whole request, and it makes no grant for the others. The approval shows the other credentials by name.
- **What the approver sees.** The agent key's name, the card item and which of its values the request uses (names such as `number` and `code`), the method, the target host and the path (no query), and the request id. **Never** a card value, a digit or the last four digits. Approving takes the approver's code and no duration (`minutes` is a `400`). The prompt says plainly that this is a payment card and that approving covers this one request only.
- **Binding.** A card has no URIs. It is usable only through a `ferrowarden_uris` field, like a secure note; a card without one is left out and counted as `card_unbound`. The bare `{{vault:NAME}}` password selector is not valid for a card.
- **Only over https.** A card value is sent only to an `https://` URL, whatever its binding says and even with `allow_http_credentials` on or `enforce_credential_hosts` off: anything else is `403` before anyone is asked. A target behind a private CA needs `forward_ca_file`.
- **Checked again after the wait.** When a held request is approved, every check runs again on the vault, the bindings and the target policy as they are then, before any value is read: a card whose binding changed meanwhile, or a request whose cards changed (`400`), is refused, and the approval is used up.
- **The answer is scrubbed of card shapes.** The number is scrubbed like a password and in the other ways it is written (digits only, groups of four with spaces, dashes or plus signs, 4-6-5 for an Amex). The security code and the expiry are too short to scrub by value without shredding responses, so they are not scrubbed by value; instead a response to a request that used a card is also scrubbed of JSON members named like a security code (`cvv`, `cvc`, `cvv2`, `cvc2`, `security_code`, `card_code`, and `code` only inside an object that also has a card-number-like member) or like an expiry (`exp_month`, `exp_year`, `expiry` and the like), of `cvv=...` parameters, and of any 13 to 19 digit sequence that passes the Luhn check and starts like a card number. A response body that is not valid UTF-8 is not returned at all (the body says it was withheld; the status and the scrubbed headers are). A request that uses a card cannot `capture` a session (`400`), and no request stores a captured value that holds a card number (`card_number`). See [security.md](security.md).

The same hold-then-retry flow, reuse of an open approval, denial cooldown and per-key limits apply as for the other kinds. Revoking the key, changing its policy or locking the vault clears open card approvals and approved ones that were not used yet.

## SSH commands

`POST /v1/ssh/exec` runs the same gate as a forward, with the kind `ssh_exec`. A request that passes the gate is run on the target. What the request spends depends on the shape: **a one-shot approval is used up by the request that passes the gate with it**, whatever the run then does, even if it fails or the target is busy (the next request, even an identical one, asks again), while **a timed grant is not spent by it**: it stays live and covers later matching requests until it ends or is revoked. The approval prompts say so. A target or credential that changed while the request waited is refused before anything is fetched or connected (`ssh_target_changed`, or `invalid_request` for an item). Which approval that spends depends on when the change is seen: a change the gate sees while the request is held clears the approval (it removes the target version's approvals), so the request uses none; a change seen after the request passed the gate (the check before the fetch) comes after the one-shot was used up, and the next request asks again.

- **When a command is held.** A matched request is held when its rule is a write (every rule is, unless the operator marked it `kind = "read"`), or when a credential it uses needs approval: the target's key item (a key item with `ferrowarden_approval` is what makes a target a write target), an item in its stdin, or an item in the `env` of the rule's profile, each by its vault field or by the agent key's `approval` patterns; or when it uses a **payment card** in stdin or in the profile's `env`, which needs approval on every use (the reason `every_use`, as for a forward; see [Cards](#cards-every-use)). A write rule on a target whose key is a read key is not held but refused (`409` `ssh_rule_needs_write_key`) before the gate: the target needs a write key, or the rule `kind = "read"`. The gate runs after every other check (the rules, the credentials against the key's policy, the credential map) and before anything is fetched or any connection is made. The agent gets what a forward gets: `approval_pending` with the approval's id (after `approval.wait_secs`, or at once when the key has too many held requests), `approval_denied`, or `approval_limit_reached`. It retries the same request after the approval.
- **One-shot: a write rule, a card, or a credential that needs approval and whose effective cap is `0`.** A card used in stdin or the profile's `env` counts as a credential with a cap of `0`, so a read rule that uses one is a one-shot and never gets a grant. The cap is `0` when its `ferrowarden_approval_max_minutes` is `0`, or is unusable, which counts as `0` (not a whole number of minutes, given twice, or above `approval.max_grant_minutes`). The approval covers **exactly the command the agent sent** and is used up by it, as a card is. The cap counts for the credentials that need approval only: a cap of `0` on a credential that needs none (it has no `ferrowarden_approval` and no `approval` pattern of the key matches it) does not make the request a one-shot. It is identified by a SHA-384 fingerprint of the agent key, the target and its **version**, the rule, the profile, the argv and stdin exactly as sent (a placeholder in stdin is a placeholder, never a value), the names of the credentials and the vault item behind each. Change anything (another argument, another stdin, another `timeout_secs`, the target's rules, host or key) and it is another command with another approval. The timeout is the effective one, so leaving `timeout_secs` out is the same as sending the default of 120. It never becomes a grant, no grant is consulted for it, and approving takes no `minutes` (`minutes: 0` is accepted; more is `400` `grant_too_long`).
- **Grant: a read rule held only by its credentials.** The approver chooses minutes up to the smallest `ferrowarden_approval_max_minutes` among the credentials that still need approval, those the request names that need it and no grant covers yet (at most `approval.max_grant_minutes`), as for a forward. The grant covers **this key, the credentials it was asked for, this target at this version and this profile**. It is **not tied to the rule that was shown**: it covers any **read rule** of that target that runs with that profile and needs only those credentials, so a request for another command, matched by another read rule, passes the gate while the grant lasts. A **write rule always needs a one-shot approval of its own**, whatever grants exist. Another profile, another target, another key or another credential is asked again. A change to the target (its version) clears its grants; and since the version is part of what a grant covers, one made for the old version never covers the changed target (see "When it ends"). An SSH grant never covers an HTTP forward, and an HTTP grant never covers SSH. An open approval is reused for the same key, target, profile and credentials, and a denial stands for `approval.pending_ttl_secs` for that scope only.
- **Root reads ([`ferrowarden-read`](ferrowarden-read.md)).** A rule for one is always a read rule with no profile, stdin, `prepare` or `bind_file`. So it is held only when the target's key item needs approval, and is then approved like any read rule: a grant, or a one-shot when that item's cap is `0`. Every call gets a single-use ticket, signed after the gate, which names the approval if there is one. Ferrowarden checks before the gate that it can make a ticket; if not, the answer is `503` `ssh_read_unavailable` before anybody is asked. It makes the ticket after the gate, from the host's protected paths as they are then, so a change to them while the request was held can still end it with `503` `ssh_read_unavailable`. A one-shot (cap `0`) is used up by then and the next request asks again; a grant is not used up.
- **What the approver sees.** The agent key, the target (name, and the user, host and port the command would run as and on), the rule (its place in the target's list and its text, and whether it is a write or a read), the program **as the rule names it**, the profile, the credentials and why each needs approval (a **one-shot** lists **every credential of the request**, those that need no approval with no reason; a **grant** lists only the credentials that needed approval and were not covered by a grant **when it was opened**, and that list is not refreshed when another grant is approved meanwhile; a command may also use credentials that need no approval, which the key's policy decides, so the list of a grant is not a limit on what the command may use), the number of arguments and the size of stdin, and the longest grant. For a one-shot the page also shows **the command as the agent sent it**, each argument cut to 256 characters, at most 64 arguments, and a count of the rest, and **its input (stdin) as sent**, with placeholders and cut to 16 KiB with a warning that says so, escaped as text. An argument that was cut to fit is marked as cut (in the admin API as `argv.truncated`, the places of the arguments that were shortened; on the pages as "cut"), so that a long argument is not taken for its first 256 characters. For a one-shot of a rule with `bind_file` it also shows **the plan** the approval is bound to (below). A grant shows the rule that was asked for and no argv or input, because it covers any read rule of the target with that profile and those credentials, and the page says so. The prompt says what approving covers (one command, which approving uses up, or the target's read rules with that profile and those credentials for the minutes chosen) and that the command runs on the target once it is approved.
- **Where the command is visible, and where it is not.** The argv appears only in the admin API's list of approvals (`GET /v1/admin/approvals`, admin key), the admin UI's approval page (a signed-in session) and the page behind the prompt's link (its token). It is **never** in an event, the notifier's message or webhook body, a metric or a log: a literal secret in argv cannot be recognised as one, so no sink may have it. The notification names the key, the target, the rule's place and program, the profile, the credentials and whether it is one command or a grant, and nothing else of the command; not the target's host or user either. The rule's text, which can hold a literal argument the operator wrote, is shown on the same three surfaces and is not in the events of a request or of an approval, or in the notifier. (The `ssh_target_create`, `ssh_target_change` and `ssh_target_delete` events record the target's rules in full, as the operator wrote them: those are the operator's policy, not a request, and [events.md](events.md) says so.)
- **When it ends.** The usual ways (time, revoking the key, changing its policy, locking the vault, a person revoking a grant), and **changing or deleting the target**: any change that makes another version of the target, and a delete, removes its open approvals, its grants and its approved commands not yet used, of every key. They are recorded as `approval_expired` and `grant_revoked` with the cause `ssh_target_change` or `ssh_target_delete`, and `host` in a grant's event is the target's name. A change that leaves the target as it was clears nothing. What is removed is **the retired version's**: an approval already opened for the new version, in the instant between the change and the clearing, stays. Ferrowarden keeps the **version each target has now**, one entry for each target (set when it starts and by every change, creation and deletion, in the order the changes were committed): a request for any other version of the target, however long it was delayed, is answered `409` `ssh_target_changed`. There are two cases. When the gate sees that on entry (the request was checked against a version that is not the target's any more), **no approval is opened**: nobody is asked, and nothing counts against the key's limits. When the target changes while the request is **held**, its approval was opened and its `approval_requested` event written already: the change **clears it** (the prompt that went out can no longer be approved) and records that as `approval_expired` with the cause `ssh_target_change` or `ssh_target_delete`; the held request is answered `409` `ssh_target_changed`, instead of an `approval_pending` with an id nobody can approve, and so is a request woken by an approval that the change removed before it could use it. Send the request again. A version is never the target's again once it is retired: it includes the target's revision and creation time, so a change that is undone, or a target deleted and made again with the same content, is a new version, and its approvals start afresh. The removal runs in the same task that saves the change, so a client that goes away mid-request cannot skip it; an approved command that was not used is recorded as `approval_expired` as well.
- **A rule that applies a plan (`bind_file`).** Such a rule is always a write, so its approval is always a one-shot. The request is bound to the **latest plan recorded** for the rule's file on the target's host and port: Ferrowarden records the SHA-384 of the file, and the run's scrubbed stdout (up to 64 KiB), each time a rule with `makes_bind_file` finishes well, in memory only. The agent sends no hash. With no record (none was made, Ferrowarden restarted, or the target that made it was changed or deleted since) the request is refused with `409` `ssh_no_plan` and nobody is asked. With one, the plan's hash is part of the approval's fingerprint, so the approval covers exactly that plan: if a newer plan is recorded before the retry, the request asks again, for the new plan. The approver sees the plan next to the command: the path, the hash, the target and time that made it, the agent key whose run made it (name and id; it can be another key than the one asking to apply it, which is not refused), and its output as text (escaped; a note says when it was cut (at 64 KiB, or at the output limit of the run) or that none was kept, because it was binary or empty). The admin API shows it as `ssh.plan` of the pending approval. Like the argv it appears on those three surfaces only, never in an event, the notification, a metric or a log (the `ssh_exec` event holds the hash, `bind_file_sha384`, and nothing of the output). Before the command runs, the wrapper on the target checks that the file still has the approved hash (#98).
- **A request that is stale.** A request captures its key's and the vault's lifecycle when it authenticates. If the key is revoked or its policy changes before the request opens, reuses or is granted an approval, the answer is `409` `key_changed` (send it again; a revoked key then fails to authenticate), and if the vault is locked meanwhile it is `503` with `{"error":"Vault is locked"}` (no `code`). When the gate refuses on entry, nothing is opened, counted or asked. When the change is found after an approval was given (a held request woken by the decision, which re-checks the key's and the vault's generations and the target's version), the prompt and the decision did happen, and what is guaranteed is that nothing ran and that the approval was not used by this request. This holds for every kind of approval, not only SSH.

  A request that gets an approval removed has three cases, and none is answered with the id of an approval that no longer exists:
  1. **Refused on entry.** The key or vault changed (or the SSH target version is not the live one) before the request opened, reused or was granted an approval: `key_changed` (409), `ssh_target_changed` (409) or, for a locked vault, `503` with the body `{"error":"Vault is locked"}` (no `code`; `vault_locked` is only the reason recorded in the event); nothing was opened, counted or asked. An SSH target that is **being changed** right now (the admin API has not finished the change) is treated as stale at every version: `ssh_target_changed`, until the change is settled; a change that fails leaves the live version as it was.
  2. **Cleared while held, undecided.** The request is held on an open approval and the key is revoked or its policy changes (`key_changed`, 409), the vault is locked (`503`, `{"error":"Vault is locked"}`, no `code`), or its SSH target changes or is deleted (`ssh_target_changed`, 409). The approval is removed with its grants and denials, so the answer has no `approval_id`.
  3. **Invalidated after approval.** The approval was given and the request was woken, but its grant was revoked or ran out before the request used it, or another identical request used the one-shot first. The request is then asked again, as one that arrives now, and gets what the check gives: a new `approval_pending` with the **new** id, `approval_denied` or `approval_limit_reached`. A create whose name the winner has taken meanwhile gets `credential_exists` (409), and a rotation the winner has started gets `rotation_in_progress` (409), checked under the lock that serializes creates and rotations: the new approval could never be used. A key or vault change found at that moment is case 1's answer.

  When the process is **shutting down**, a held request is answered `approval_pending` with the approval's id while it is still open; if it is gone, `503` `shutting_down` (no `approval_id`, retryable once Ferrowarden is back): nothing is asked again, no prompt is opened, no lock is taken and the vault is not synced. An id the answer names was open when the gate looked it up; a person can decide it right after.

  A held request whose approval **expired** (its time to live ran out and the sweep removed it) is also asked again and gets the new id. When the wait ends with the approval **still open**, the answer is `approval_pending` with that approval's id, and the same request passes once a person approves it.
- **Who approved.** The `ssh_exec` event of a request that went through the gate carries `approval_id`, `approver`, `via` and `grant_id` (a grant only) as a forward's does, `approval_result` (`one_shot`, `granted_by_grant`, `approved_while_waiting`, or what stopped it: `pending`, `denied`, `limit_reached`) and `approval_shape` (`one_shot` or `grant`). See [events.md](events.md#who-approved-an-action).

## Which credentials need approval

There are two sources. **Either one is enough**, and neither can switch the other off.

**1. The vault item.** Add a custom field named `ferrowarden_approval` to the item, with the value `required`. It is a reserved field, like [`ferrowarden_uris`](native-vault.md): Ferrowarden reads it and does not offer it as a field, so `{{vault:name:field:ferrowarden_approval}}` is an unknown field (`422`) and the field does not show in the credential listing. The name matches in any letter case and with surrounding spaces, so a mistyped capital still requires approval.

The value is compared after trimming, in any letter case, and `required` is the only spelling that is clean. **Any other value, including an empty one, also means required.** A typo can only make a credential stricter. Ferrowarden counts such items in the `vault_sync` event, as `warnings.approval_field_invalid`, and logs a warning, so you can fix the spelling.

**2. The agent key's policy.** A key has an `approval` list of credential name patterns, with the same syntax, limits and wildcard matching as `credentials`. A credential whose name matches needs approval **for that key**:

```bash
curl -s -X POST https://ferrowarden.lan:3000/v1/admin/keys \
  -H "X-Admin-Key: $FERROWARDEN_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"homelab-agent","credentials":["*"],"methods":["*"],"approval":["proxmox_*","firewall"]}'
```

`approval` is optional when you create a key and is `[]` when left out: no extra requirement. This is what a key created before this feature has, and a key file without the field loads that way. `null` is rejected like every other policy value. `PATCH /v1/admin/keys/{id}` takes it with the same rules as the other lists (a field that is left out is unchanged). `["*"]` requires approval for every credential.

A key policy can **never exempt** an item that carries the vault field. A policy that removes or narrows approval patterns is treated as a **widening** of access: the admin UI asks you to confirm it, as it does for more credentials or more methods.

Approval is granted per **agent key**, **vault item** and **target origin** (scheme, host and port). The selector does not matter: approving `proxmox` covers `{{vault:proxmox}}`, `{{vault:proxmox:username}}` and `{{vault:proxmox:field:x}}` for that key at that origin. A grant covers the **vault item** it was given for, not the name: if that item is deleted and another item gets the name (or the name comes to mean another item), the new item needs an approval of its own, even while the grant lasts. This holds for the KV backend too: a KV secret deleted with its metadata and written again at the same path is a new item, with a new id ([kv-backend.md](kv-backend.md#secrets-that-are-left-out)); a new version of a secret is the same item. A request held for approval while that happens is refused (`400` `invalid_request`, send it again) when the new item needs approval too, and the request sent again asks about it. If the new item needs no approval (no `ferrowarden_approval`, no `approval` pattern of the key for its name), the held request goes on as any request with that item would: there is nothing to approve for it. Grants list the item ids they cover (`item_ids` in `GET /v1/admin/approvals` and in the grant events, `approval_granted`, `grant_revoked` and `grant_expired`; the item id on the admin UI's grant list). A captured session (`{{session:...}}`) **inherits the approval of the request that produced it**: see [Write credentials](#write-credentials-sessions-and-the-cap-on-a-grant).

The policy preview (`POST /v1/admin/keys/{id}/preview`) says which credentials the draft reaches would need approval and why (`vault_field`, `key_policy` or both), and, for a request you give it, which of its credentials would. A preview never creates an approval.

## Write credentials: sessions and the cap on a grant

Many services issue separate credentials for reading and for writing (Proxmox has a read-only API token and a login or token that can change things). The agent uses the read-only one freely. **Any use of the write one needs a person**, and nothing gets around that: not the agent, not its key policy, not a login's session.

**Sessions inherit approval.** A request can [capture](sessions.md) a login's ticket or token from the answer and use it later as `{{session:NAME}}`. For a write credential, that session **is** write access. So a session remembers the items of the request that produced it which needed approval (its **source items**), with the reasons and the cap of each. Using the session goes through the approval gate for those items, exactly as if the request used them:

- An active **grant** for that key, origin and item allows it.
- Otherwise the request is held for approval like any other. The prompt (the admin UI, `GET /v1/admin/approvals` and the notification) says which session it came in through and from which credential: "session `pve_ticket`, from `proxmox_write`".
- A request that uses **only sessions**, with no `{{vault:...}}` placeholder at all, goes through the gate too when a session has source items.
- A **one-shot approval** (a card, an item whose cap is `0`) covers one request only, and does not carry over to a later use of the session.
- A session made from a request that needed no approval behaves as it always did. A session made by a request that itself used a session inherits that session's sources too.
- The reasons are the **union** of the stored ones and what the item and the key's policy say now: removing the `ferrowarden_approval` field after the login does not free its sessions. The cap is the **smaller** of the stored one and the item's now.
- **A session never outlives its source being allowed.** (This holds for every credential a session was captured with, approval or not: [sessions.md](sessions.md#what-ends-a-session).) If the source item is gone from the vault, replaced by another item of the same name, no longer bound to the session's host, hidden from the key by its policy or set to ask for the master password again, the session is dropped (a `session_delete` event with the cause `source_changed`) at the vault sync that sees it, or at the use that finds it, whichever comes first. A key revoke, a policy change and a vault lock already drop every session of the key.
- A request that uses a payment card cannot capture a session, as before.

**The cap on a grant.** An item can say how long a grant for it may be, with the reserved field **`ferrowarden_approval_max_minutes`** (a custom field on a Vaultwarden item, a `custom_metadata` key on a [KV secret](kv-backend.md)): a whole number of minutes from `0` to `approval.max_grant_minutes`. A write token might allow 15 minutes while other items allow a day.

- **`0` means every use needs its own approval**, like a card: no grant, exactly one request (below).
- **An unreadable or out-of-range value is treated as `0`** (fail closed): not a whole number (`15m`, `-1`, `1.5`, empty), above `approval.max_grant_minutes`, or given twice. The sync reports the count as `warnings.approval_max_minutes_invalid` in the `vault_sync` event, and logs a warning.
- **A cap does not make an item need approval.** An item with a cap and no `ferrowarden_approval` field is not asked about because of it: set the field too (or list the item in a key's `approval` patterns, where the cap then applies). The sync counts such items as `warnings.approval_max_minutes_without_approval` so the missing field is noticed.
- **The effective maximum** of an approval is the **smallest cap among the items it covers**, the sessions' source items included, and never more than `approval.max_grant_minutes`. The prompt, the admin UI and `GET /v1/admin/approvals` show it (`max_minutes`) and which credential set it (`max_minutes_credential`); the grant's event records the minutes chosen and the maximum.
- The cap bounds a grant **when it is given**: lowering it later does not shorten a grant that exists. A cap that comes down while a request waits for approval is applied to that approval, and a request that was approved as a grant when its cap has since become `0` is refused (`400`: send it again).

**The approver chooses the length, up to the maximum.**

- **Admin web UI:** the form shows the effective maximum and which item set it, offers only the presets (5, 15, 60, 240 minutes) that fit, and refuses a longer number with a message that names the maximum. Nothing is cut to fit.
- **Admin API:** `POST /v1/admin/approvals/{id}/approve` with `{ "minutes": N, "approver": "NAME", "code": "123456" }`. Longer than the effective maximum is `400` with `code` `grant_too_long`, naming the maximum; the approval stays open.
- **The page behind a notification link:** the same duration choice as the admin UI form (the effective maximum, the presets that fit, a number), with the approver's name and code. See [below](#deciding).

**With an effective maximum of `0`** (a covered item needs approval for every use) approving lets exactly the request through that was held, or its identical retry if it was not held (within `approval.pending_ttl_secs`), and makes no grant. It is the mechanism of [cards](#cards-every-use): identified by a fingerprint of the request as the agent sent it (key, method, URL, headers, body, `capture` entries, the items and the sessions it uses). The next use asks again, and so does an identical request that was held on the same approval and found it used up by another: it is asked again as a request that arrives now, so it is answered `approval_pending` with the id of a **new** approval (or `approval_limit_reached` or `approval_denied`, as that check says), never with the id of the approval that was used up. In the UI there is no duration field: the button approves this one request, and the page says so. In the API the body has no `minutes`, or `{ "minutes": 0 }` (any `minutes` above 0 is `400` `grant_too_long`), and still the approver and code, and the answer has `"one_shot": true` and `"max_minutes": 0`. The approval's `kind` stays `forward`; `one_shot` and `max_minutes` tell them apart. The approver is shown [the whole request](#what-a-one-request-approval-shows). The `forward` event's `approval` detail is `one_shot`.

## What the agent sees

The gate is the last check of `POST /v1/forward`: after the key's policy, the vault state, the target policy, host binding and sessions, and before any value is fetched or any connection is opened. So nobody is asked about a request that would be refused anyway.

1. If every item that needs approval has a live grant for this key and origin, the request goes on.
2. If a human denied one of them in the last `approval.pending_ttl_secs`, the answer is `403` with `code` `approval_denied`, at once, with no new prompt.
3. Otherwise the request is **held** for up to `approval.wait_secs` (60 by default). If an approval for the same key, origin and items is already open, the request waits on it and no second prompt is sent. If not, one is opened and a prompt goes out.
   - **Approved** while it waits: the request goes on and the answer is the target's.
   - **Denied**: `403`, `code` `approval_denied`. The agent should stop and tell its human.
   - **Nobody decided** when the wait ends: `403`, `code` `approval_pending`, with an `approval_id`. The message tells the agent to ask its human to approve and then **retry the same request**.
   - The client **disconnects**: the request ends there, before anything is fetched or sent, the approval stays open, and the retry will find it. The event of the request is still written: `forward` with `approval` `pending`, `ssh_exec` with `approval_result` `pending`. (A [write-file](api-reference.md#post-v1sshwrite-file) is the exception: once approved it runs, whoever is still listening.)

```json
{
  "error": "Approval required: a human has to approve this request. Ask your human to approve approval 2m3x8Qk0Zr1YtV5pUa9bLw in the Ferrowarden admin UI, then retry the same request.",
  "code": "approval_pending",
  "approval_id": "2m3x8Qk0Zr1YtV5pUa9bLw"
}
```

The pending approval stays open for `approval.pending_ttl_secs` (10 minutes by default) after it was opened. If a human approves it after the request gave up, the grant exists and the agent's retry passes. The MCP server renders these answers for the agent ([mcp.md](mcp.md)).

| Status | `code` | Meaning |
|---|---|---|
| `403` | `approval_pending` | Nobody has decided yet. Ask your human, then retry the same request. |
| `403` | `approval_denied` | A human said no. Stop. |
| `429` | `approval_limit_reached` | This key has too many open or recent approval requests. Do not retry now. |

These codes are stable, and are also the event reason codes ([events.md](events.md#reason-codes)).

## Deciding

**Admin web UI.** The **Approvals** page lists the approvals waiting for a decision and the live grants (with the time each starts when the approver chose a [not before](#time-conditions)). The navigation shows how many are waiting. The page of one approval shows the agent key, the credentials and why each needs approval, the method, the target's scheme, host and port, the path, the full URL **as the agent sent it** (with placeholders, never values), for an approval of one request [its headers, body and captures too](#what-a-one-request-approval-shows), the request id and when the approval was opened and closes. Approve takes a duration: presets of 5, 15, 60 and 240 minutes (only those up to the approval's maximum), or a number of minutes from 1 to the approval's maximum (`approval.max_grant_minutes`, or less when an item's `ferrowarden_approval_max_minutes` is lower: the page says which). With a maximum of 0 there is no duration: the button approves this one request. Deny needs nothing more.

Approve, Deny and Revoke here are **sensitive actions**, like creating a key: they need a sign-in within the last 10 minutes (with the vault master password, with an account of the store on the KV backend, or with a [local account](admin-ui.md#local-accounts)), the session's CSRF token and a same-origin request. The approver recorded in events is the account you signed in as (the Vaultwarden email, or the username), and no code is asked for: the sign-in is the proof.

**The page behind a notification link.** The link in a prompt (`<ui.public_url>/approvals/<id>?k=<token>`) opens a page on the UI server that needs **no sign-in**. It shows the request as the agent sent it (placeholders, never a value) and a form: the approver's name, the current code from their authenticator app, and the same duration choice as the admin UI. **The link alone approves nothing**: a right code does. The id is not a capability either: the agent that asked is told the id of its own approval, so the page also needs the **link token**, a second, random value made for each approval. The page:

- **needs the link token for the page and for every POST from it.** The token is 256 random bits from the operating system, made when the approval is opened and written only into the link of the prompt (the notifier's message). The approval keeps only its SHA-384 digest, in memory, and the digests are compared in constant time. It is not in the answer to the agent, in the admin API's listing of approvals, in an event, in a log line or in a metric: the one event that carries the prompt (`approval_requested`) is recorded without it, and the notifier is given a copy of that event that has the link. A missing or wrong token gets the page for an approval that is not there (the same page as an unknown id), is never passed to the code check, and so **does not count towards any approver's budget of wrong codes**; it costs the client address one request of the page's own rate limit (below), like every request to the page. The token is in the query of the link (`?k=`); the forms send it back in their body, so no other address carries it. Every page of the UI is answered with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and Ferrowarden writes no request address in its logs. **What the token does not stop:** whoever receives the notification (or reads it where the notifier sends it) can open the page and spend an approver's budget of wrong codes, and a reverse proxy in front of the UI that logs full request addresses writes the token down;
- checks the code with the same function as the admin API: a code works once, wrong codes count towards the approvers' lockout (the same limits as the sign-in, 5 per client address and 10 in all in 15 minutes, in a separate count from the sign-in's) and towards the approver's own lock (ten in 30 days, from anywhere, whatever right codes came between: the approver then refuses every code until a signed-in admin resets it or it is enrolled again, see [read-write-credentials.md](read-write-credentials.md#approvers-and-their-codes)), and with no approver enrolled nothing is accepted (the page says so);
- has a form token instead of a session's CSRF token, made for that one approval and good for 15 minutes (an HMAC under a key made at start, so a restart ends every open form), and needs the same-origin proof;
- is served only while the approval is pending. A decided, expired, cleared or unknown approval is one neutral "no longer pending" page, with nothing about the approval;
- offers **Deny** without a code, with only the form token;
- is **rate-limited per client address**, GET and POST alike (60 requests a minute, a burst of 20), because it is the one approval surface that needs no sign-in;
- is served on the UI listener like every UI page, so the UI's own rules apply: HTTPS (or a trusted proxy, or `ui.insecure_http`), the strict security headers, no script. It works when the UI binds to localhost only; `ui.public_url` only decides what the link in the prompt says (it can be the address you reach the UI at through a tunnel or proxy).

The approver recorded is the approver's name, and the events say `via` `link`.

**Anyone who can reach the page can lock out code approvals.** The lockout of wrong codes is shared by the admin API and this page (and is a separate count from the one for admin UI sign-ins), and its instance-wide limit (10 wrong codes in 15 minutes, from any addresses) holds for everyone. Someone who has the admin key (and so can send codes to the admin API), or who received the notification (and so has the link token), can spend those failures on purpose, and then no code is accepted anywhere until the window passes. Reaching the page with only an approval id, which the agent that asked is told, is not enough. Ten wrong codes in 30 days for one approver's name also lock that approver, and that lock does not pass with time: it stays until a signed-in admin resets it in the admin UI, someone with the container runs `ferrowarden approver unlock NAME`, or the approver is removed and enrolled again. That fails closed: nothing is approved by mistake, and **approving in the admin UI keeps working** because it takes a sign-in, not a code. It is one more reason not to expose the UI port to the public internet: keep it on an internal network or behind a VPN or an authenticating proxy, and send the notification link to people who can reach it.

**Admin API** (the admin key; approving also needs an approver's one-time code, while listing, denying and ending a grant need the key only):

| Route | |
|---|---|
| `GET /v1/admin/approvals` | the pending approvals and the live grants |
| `POST /v1/admin/approvals/{id}/approve` | **every kind** needs `"approver"` and `"code"` in the body. A `forward` approval also needs `"minutes": N`, 1 to the approval's `max_minutes` (at most `approval.max_grant_minutes`), strict JSON, no default; longer is `400` `grant_too_long`. A `forward` approval whose `max_minutes` is `0`, a `create`, a `rotate` and a `card_use` approval take no `minutes` (a `forward` one also takes `{ "minutes": 0 }`); a `minutes` on a create, rotate or card use is a `400`. The answer says the `kind` |
| `POST /v1/admin/approvals/{id}/deny` | no body |
| `DELETE /v1/admin/grants/{id}` | end a grant early |

A `forward`, `card_use` or `ssh_exec` approval also takes an optional `"not_before"` (RFC 3339 with an offset), see [Time conditions](#time-conditions); the answer and the grant in it then carry `not_before`.

Without `approver` and `code` the answer is `400` with `code` `approver_code_required`. A code that is wrong, used, for an approver that does not exist, or sent when none is enrolled is `403` `approver_code_invalid`, the same answer for each, and it counts towards the lockout; while the lockout holds even a right code is `429` `approver_locked`. A code for an approver that is locked (ten wrong codes in 30 days) is `403` `approver_code_invalid` too, whether it is right or wrong, and is not checked. The code is checked after the rest of the body, so a mistyped length uses none up. The approver recorded is the approver's name; for a denial and an ended grant (which need no code) it is `admin_api`. An approval that is no longer pending (decided, expired or cleared) is a `409` and nothing changes. The agent API has no route that decides, and an agent key is refused on every admin route.

## Grants

Approving creates a **grant** for the approval's agent key, its credentials and its origin. Each credential is the **vault item** it was when the approval was asked for: an item that gets one of the names later (the first deleted and another made, say) is not covered and is asked about again. It lasts the minutes the approver chose. While it lives, every request of that key for those credentials at that origin passes without a prompt, whatever its method, path or selector: **a grant is not tied to the request that was shown**. The approval page says so. Grants live in memory only: a restart clears them.

Approvers pick the duration to match the task: 5 minutes for one call, an hour for a multi-step job. Each grant is listed, with who approved it and when it ends, on the Approvals page and in `GET /v1/admin/approvals`, and can be revoked early.

A denial works the other way: for `approval.pending_ttl_secs` after it, the same key's requests for that credential at that origin get `approval_denied` at once. A later approval of an approval that was already open replaces a denial.

## Time conditions

Two conditions on **when** a request may run, for forwards and SSH commands (`POST /v1/ssh/exec`, and `POST /v1/ssh/write-file`, which goes through the same gate). Ferrowarden has no scheduler: it never runs a request later by itself. The agent retries.

**Run windows** say when a credential, an SSH rule or an SSH profile may be used. A window is `HH:MM-HH:MM` on a 24-hour clock in `approval.time_zone`, optionally after weekdays:

| Entry | Meaning |
|---|---|
| `02:00-05:00` | every day, from 02:00 up to (not including) 05:00 |
| `Mon-Fri 02:00-05:00` | on Monday to Friday |
| `Sat,Sun 00:00-06:00` | on Saturday and Sunday |
| `Mon 01:00-02:00` | on Monday |
| `Fri 22:00-06:00` | an end at or before the start crosses midnight: Friday 22:00 to Saturday 06:00; **the weekday is the day it starts on** |
| `00:00-00:00` | the whole day (any equal start and end is a full 24 hours from the start) |

The start is inclusive, the end exclusive. Weekdays are exactly `Mon Tue Wed Thu Fri Sat Sun`; a range may wrap (`Fri-Mon`), and a list is separated by commas with no space. Parsing is strict: anything else is refused, naming the entry. At most 16 entries in a set. On an SSH rule or profile the set is `windows = ["Mon-Fri 02:00-05:00", ...]` (a `windows` array of the rule or profile in the target's JSON or `[[ssh.targets]]`, part of the target's `version` only when it is not empty). On a vault item it is the reserved field **`ferrowarden_windows`** (a custom field on a Vaultwarden item, a `custom_metadata` key on a [KV secret](kv-backend.md)), whose text holds the entries **separated by a semicolon or a new line** (a comma already separates weekdays inside an entry). An item whose `ferrowarden_windows` cannot be read (an invalid entry, more than 16, empty, or the field given twice) **cannot be used** (fail closed): requests that use it are refused `403` `credential_windows_invalid` and the sync reports `warnings.windows_invalid`. The message names the item, never a value.

A request runs only if **every** set that applies allows the time now: those of the credentials it uses (a session's source credentials included, and for an SSH command the target's key and the profile's git key), of the matching rule and of the rule's profile. Outside them the request is refused **before the approval decision**, so nobody is asked and nothing is fetched: `409` `outside_window`, with a message that names what restricts it, and the next time every set allows (as RFC 3339 in the configured zone, with its offset) also as `runs_after` in the body (absent when no window opens within the next 8 days). The check is made **again after the approval gate**, before anything is fetched, and **a last time after the fetch, immediately before anything is sent** (a window that closes while a value is being read still refuses the request). A request that uses a captured session is checked against the current windows of **every** credential the session was captured with, whether or not they needed approval. Only the refusal before the approval decision spares the approver: one after the gate can follow an approval that was given.

Daylight-saving time: a local time that does not exist (the hour skipped in spring) is moved to the first valid instant after it, and a time that happens twice (autumn) is taken at its first occurrence. Ferrowarden looks at most 8 days ahead for the next time a set opens.

**Not before** lets the approver say "approve, but not before 02:30". The approve call takes an optional **`not_before`** (RFC 3339 with an offset), and the admin UI's approval page and the page behind a notification link have an optional time input, read in `approval.time_zone` (the page says which zone). It is at most 24 hours ahead (later is `400`), and a time up to a minute in the past counts as now (an older one is `400`); it is not offered for creating or rotating a credential (`400`).

- Until then, the request that is held is released with `403` `approval_pending` carrying `runs_after`, and so is every retry (the same one-shot request, or any request a grant covers): they are **not run**, and **no new approval is opened**, so nobody is asked again. Once the time has come the retry passes.
- An approved one-shot is kept unused until its `not_before` plus the usual unused lifetime (`approval.pending_ttl_secs`).
- **A grant's minutes count from `not_before`**: a 60 minute grant with a `not_before` of 02:30 covers 02:30 to 03:30.
- `not_before` is in the `approval_granted` event, the grant's view and the approval page, and the event of the request that was let through by such an approval names it among the approval details.

## Limits

An agent cannot flood you with prompts. These are in addition to the agent rate limiter:

| Setting | Default | What happens beyond it |
|---|---|---|
| `approval.max_pending_per_key` | 3 | A fourth distinct open approval is `429 approval_limit_reached`. |
| `approval.max_requests_per_key_per_hour` | 20 | New prompts per key in a **sliding** hour (each prompt counts for 60 minutes): the next is `429 approval_limit_reached`. |
| `approval.max_waiters_per_key` | 8 | Requests of one key that are held at once; beyond it a request is answered `approval_pending` at once instead of being held. |

`approval.time_zone` (default `UTC`) is not a limit: it is the zone of [time conditions](#time-conditions).

Requests that wait on an approval that is already open do not count against the first two.

## The prompt

A new approval sends **one** notification, in the category `approval`: the `approval_requested` event is recorded and the prompt is queued for the notifier at the moment the approval opens, under the approval store's lock (so nothing that removes the approval can record its expiry first). Queued is not sent: before each attempt to send the prompt (and before each retry) the sender checks that the approval is still open, and when that check finds the approval gone (decided, expired, or cleared by a key change, a locked vault or a changed SSH target) the prompt is **skipped**: logged at debug with the approval id only and counted as `skipped`. The check is not atomic with the send: an approval removed between the check and the send can still have its prompt delivered, and a prompt already on the wire is not recalled. It is on by default whenever a notifier is configured: an approval nobody hears about is useless. Decisions and expiry do not notify by default; they are [events](#events-and-metrics). The prompt has the agent key name, the credential names, the method, the target host (with the port when it is not the default), the path **without the query string**, cut to 200 characters, the approval id, when it closes and a link.

The prompt carries the **path**, which other notifications do not (they show the host only). You need it to decide, and the query string, headers and body are still never included. The agent writes the path, so it can hold anything the agent chose to put there. Ferrowarden has not read a credential value from the vault at this point, so none can come from there. See [notifications.md](notifications.md#the-approval-prompt).

The link is `<ui.public_url>/approvals/<id>?k=<token>` (the token is the approval's own: see [above](#deciding), and it is in the notification and nowhere else). Set `ui.public_url` to the address you reach the admin UI at: an absolute `https://` URL, or `http://` only with `ui.insecure_http`. Without it, the prompt says to open the Approvals page of the admin UI. If an approval is opened and no notifier is configured, Ferrowarden logs a warning once; the UI and the API still work.

## Configuration

```toml
[approval]
wait_secs = 60                    # 1 to 300: how long a request is held
pending_ttl_secs = 600            # at least wait_secs, at most 3600
max_grant_minutes = 480           # 1 to 10080
max_pending_per_key = 3           # 1 to 50
max_requests_per_key_per_hour = 20  # 1 to 1000
max_waiters_per_key = 8           # 1 to 100
time_zone = "UTC"                 # IANA name; run windows and "not before" are read in it

[ui]
public_url = "https://ferrowarden-admin.example.com"
```

Environment variables: `FERROWARDEN_APPROVAL__WAIT_SECS` and so on, and `FERROWARDEN_UI__PUBLIC_URL`. All are validated at start. Add `approval` to `notify.events` if you set that list yourself.

## Reverse proxies and timeouts

A held request lasts up to `approval.wait_secs` and then the forward itself (`forward_timeout_secs`, 30 by default). Ferrowarden does not cut it off earlier: the server has no request timeout of its own (only the headers have to arrive [in time](operations.md#connection-limits)). **A reverse proxy in front of the API port needs a read timeout above `wait_secs`**, 300 seconds at most, plus the forward time. Without that, the proxy gives up first and the agent sees a gateway error, not `approval_pending`.

The MCP server's default timeout is 400 seconds so that it never gives up before Ferrowarden answers. If you set `FERROWARDEN_MCP_TIMEOUT_SECS` yourself, keep it above `approval.wait_secs` plus `forward_timeout_secs`. Agents that call the API directly need the same.

When Ferrowarden stops, held requests are answered at once instead of delaying the shutdown: `approval_pending` with the id while the approval is open, otherwise `503` `shutting_down`.

## Events and metrics

Events (never a value): every approval event carries `kind` (`forward`, `create`, `rotate`, `card_use` or `ssh_exec`; a card use has a `card_use` object with the card names and the names of the values used, and the `forward` event's `approval` detail is `card_use` once the gate let it through, with `card_use: true` on every forward that reached the card gate). `approval_requested` (key, credentials, reasons, method, host, path without query, approval id, expiry; for an `ssh_exec`, the target, the rule's place and program, the profile, `write_rule` and `one_shot` instead of the request, and never the command; never the link, which carries the approval's token and goes to the notifier only; for a create, the `create` object instead of the request; for a rotation, the `rotate` object), `approval_granted` (approver, `via` `api`, `ui` or `link`, minutes, the maximum it could have been, grant expiry; a refused code is the same event with outcome `failure`, the approval id and the name given, never a code), `approval_denied` (approver), `approval_expired` (with `cause`: `timeout`, `key_revoke`, `key_policy_change`, `vault_lock`, `ssh_target_change` or `ssh_target_delete`), `grant_revoked` (approver, grant id) and `grant_expired`. The `forward` event has an `approval` detail when the gate ran: `granted_by_grant`, `approved_while_waiting`, `one_shot` (an item that needs approval for every use, approved for that one request), `card_use`, `pending`, `denied` or `limit_reached`.

**Who approved an action.** The event of an action that a person approved says who: a `forward` or an `ssh_exec` that got through the gate, an `ssh_write_file`, a `credential_create` and a `credential_rotate_start` carry `approval_id`, `approver` and `via`, and `grant_id` when the decision made a grant. Use them to answer "who approved this write" from the action's own event. A request through a session whose source credential needs approval names the source's decision. When the credentials of one forward were approved by different decisions, `details.approvals` lists them. The fields, and what is not in them, are in [events.md](events.md#who-approved-an-action).

Metrics: `ferrowarden_card_uses_total{outcome}` (`approved`, `denied`, `pending`, `limit_reached`; `ferrowarden_forward_approval_total{result}` also gains `card_use`), `ferrowarden_approval_requests_total{outcome}` (`granted`, `denied`, `expired`, `limit_reached`), `ferrowarden_approvals_pending`, `ferrowarden_approval_grants_active` and `ferrowarden_forward_approval_total{result}`. See [metrics.md](metrics.md).

## What ends a grant or an approval

- Time: the grant's minutes, or `approval.pending_ttl_secs` for an open approval (`approval_expired`, cause `timeout`; `grant_expired`).
- Revoking the key, or changing its policy (any change): its open approvals and grants are cleared, with the cause.
- The vault locking: every approval and grant is cleared.
- A restart: nothing is written to disk.
- For a `create`, a `rotate`, a `card_use` or a one-shot `ssh_exec`: its single use, or `approval.pending_ttl_secs` after it was approved without being used.
- For an `ssh_exec`: changing or deleting its target (cause `ssh_target_change` or `ssh_target_delete`).
- A person revoking a grant (UI or `DELETE /v1/admin/grants/{id}`).

## What this does not protect against

- **A grant is not tied to the shown request.** The approver sees one request, but approves its key, credentials and origin for the minutes chosen. A prompt-injected agent can use that window. Choose short grants for sensitive items, and revoke early.
- **An approval takes a second factor the admin key does not have.** The admin API and the notification page approve only with an approver's one-time code, so a stolen admin key (or a script that holds it, or an agent that found it) cannot approve its own request. The approvers' secrets are in the data volume (mode 0600, not encrypted: the server must compute with them), so access to the volume is access to the codes; the admin key and the volume are two things to protect, not one. Enrolling an approver takes the admin UI or the container, never the admin API.
- **The approver is a person.** The page shows the request as the agent sent it. An agent that disguises what it is doing (an innocent path that the target treats as destructive) is not stopped by Ferrowarden. Read the prompt.
- **Approval does not make the target safe.** After a yes, the usual limits apply (host binding, target policy, scrubbing), and no more.
- **It is not authentication of the agent.** It decides about requests that agent key makes.
- **Notifications can be lost or read by others.** The prompt shows the path. Use a notifier you trust, over TLS ([notifications.md](notifications.md)). If you prefer not to receive paths, leave `approval` out of `notify.events` and check the Approvals page.
- **Items with master password re-prompt** are still refused ([security.md](security.md)): approval is not that feature.
