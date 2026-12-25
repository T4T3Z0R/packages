# Protected package operations

**Production status:** R07 activation is complete. See the [current production operations addendum](package-operations-r07.md) for the activated architecture, retained compatibility infrastructure and outstanding obligations.
Historical transition instructions below do not authorize a new migration or retirement operation.

The final candidate publishes approved unsigned ZIPs through the shared package publisher. It signs package assets, verifies their delivery, and conditionally advances signed `repo-metadata`. This candidate removes the legacy release writer and its maintenance registration. The pre-bootstrap migration stage has its own [production dependency inventory](package-infrastructure-removal-r04-d.md).

The restoration, pool maintenance and history migration dispatches use the owner-reviewed `arch-repo-publish` environment, main-only eligibility and the same serialized queue as the thirteen replacement publishers. They install native Arch tools, check out the exact workflow revision and verify signatures with the public key from that revision. The shared local action hands the typed dispatch to the respective R03 callable and preserves its exit status. Recovery retains its own verification status with `publication_verified: false`.

Each run exposes the callable's sanitized result and plan, when available, in the job logs. The shared action exports only the verified migration approval inventory path; the internal process exit status remains available to the reporting step. Completion notification runs once when the runner can execute it. The summary reports the operation's result, actual process exit and separate Pushover outcome. Missing or invalid final evidence leaves the operation unresolved for review. If a validated result and the process outcome disagree, the operation remains unresolved and the job log retains the runtime result as diagnostic evidence. Setup failure uses the workflow's checkout-independent fallback and attempts notification if curl and the Pushover credentials are available.

Migration has a 120-minute job timeout. The operation process gets 110 minutes with SIGINT at expiry and SIGKILL after another 30 seconds. The install, checkout and inventory upload steps are capped at five, two and one minutes respectively. The workflow reports GNU timeout's exit status when supervision intervenes and preserves any independently readable plan and nonzero result.

## Candidate review and publication (replacement architecture)

These instructions apply after the separately authorized R07 activation, not to
current legacy production writers. The package upstream check runs daily at
10:17 UTC. It reports approved registry entries and scheduled candidate review
creation; its manual discovery run is not permission to publish. For an explicit
review request, the owner may dispatch `create-package-candidate-review.yml`
with the package, exact currently discovered candidate and the confirmation
`CREATE REVIEW ISSUE`. Review the issue's author, package, selected source and
candidate before recording a decision. `candidate:denied`,
`candidate:postponed` and `candidate:pinned` apply to that candidate, not a new
package-wide policy. A renamed issue retains its review identity; restore the
canonical candidate title before approval. The owner applies `candidate:approved` to request source
selection. Approval alone is neither validation nor signing authority.

Review the generated source-selection PR, its exact source identity and
infrastructure changes. The approved merge-commit path triggers the unsigned
validation controller. Check the exact workflow revision, source, run and
attempt, the validation outcome and artifact identity. A successful unsigned
build is not a published package. Do not reuse a stale artifact across attempts.
For actual publication dispatch the registered package workflow from `main` with
`publish=true`, the exact `expected_revision`, and any package-specific source
input required by that workflow (for GameShell and Noctalia custom, the manifest-approved
`source_ref`; for Noctalia Greeter, the approved `source_tag`). Review the fresh
same-run candidate and approve the protected environment only after the inputs
and intended package set agree. See the
[publisher outcome contract](package-publisher-r02-d.md). Successful successor
metadata commits retain a `packages-publication-v1` JSON receipt in the commit
body, linking the approved source and infrastructure revision, validation run
and attempt, artifact identity and digest, and package filenames and digests.
The receipt is Git history, not part of the signed Pacman database; upstream
object reachability and hosted commit readback still require qualification.

When a run fails or is interrupted, inspect its exact run and attempt before any
retry. A failed later attempt does not erase an earlier successful publication.
A notification failure does not negate a verified publication. A missing result,
ambiguous upload/commit, unexpected head or unconfirmed public convergence is
not proof that no mutation occurred. Check the current authoritative metadata
head, the four signed metadata files and their referenced asset identities, the
release inventory and the existing run/result evidence. Do not blindly rerun a
protected publication. Preserve verified successors awaiting public convergence;
staleness alone does not justify restoration.

Each staging write now emits a `publication_upload_intent=` JSON record in the
protected publisher job log before sending the upload. Its label is
`packages-r02-<run ID>-<attempt>-<32 hexadecimal nonce characters>`. The
record identifies the exact run, attempt, infrastructure revision, unsigned
artifact ID and digest, release ID, expected metadata head, filename, expected
byte length and SHA-256, and all asset IDs already observed before the write.
The candidate filenames were checked for absence in the admitted pre-staging
inventory; this is not an atomic reservation of those names.

For a lost runner, retrieve the log for that exact run and attempt, not the
latest rerun. Match the intent to the independently observed release ID, exact
asset name, label, size, digest and newly observed asset ID (absent from the
intent's occupied IDs). Compare the expected head and independently authenticate
the current signed metadata and its references. A starter or mismatched byte
record requires separate evidence and owner review; never infer ownership from
a filename or run number alone. The label and flushed log are correlation
records, not authenticated deletion authority. Logs can be delayed, lost or
expired; absent or conflicting intent evidence requires preservation. Retain the
exact-ID and reference checks, writer hold and separately approved cleanup
procedure below. No new automatic cleanup or retry path is introduced.

If the head requires restoration, use the protected restoration dispatch with
`restore=true`, the exact approved infrastructure revision, the current metadata
head and the verified signed ancestor; follow the existing admission and public
verification requirements. Verify the restored head and package references
before authorizing any further mutation. For interrupted staging, inspect exact
asset IDs, names, digest, size, labels, ownership evidence and signed metadata
references under a writer hold. Only separately authorized, demonstrably owned,
unreferenced partial assets may be removed; recheck the authoritative head and
inventory before each removal. Preserve uncertain or foreign assets and obtain
owner review rather than guessing. Once the repository is consistent and the
approved source is still current, deliberately dispatch a fresh validation and
publication if required. Do not automatically delete candidate branches, prune
orphan assets, restore metadata or redispatch workflows.

Restoration commits now retain a `packages-restoration-v1` JSON receipt with
the exact authenticated source commit and SHA-256 digests of the four restored
metadata files. Both automatic and operator restoration use the same receipt.
The existing conditional commit and readback verify the exact message and bytes.
Maintenance checks the current signed metadata, receipt digests, the source
tree's exact blobs and sizes, its strict ancestry of the superseded head,
and unchanged unrelated tree entries at the checked endpoints. It then
authenticates the preceding distinct signed generation and verifies retained
assets as before. It need not fetch every intermediate revision. Receipts are
evidence pointers, not signatures or additional rollback authority. A malformed
or contradictory receipt blocks maintenance; old headline-only restoration
commits retain the bounded history walk. Receipt ancestry comparisons share
the existing revision/comparison budget with explicit historical nominations.
No new maintenance delete authority or publication request allocation is added.

## Emergency restoration and deliberate rollback (R06)

Emergency recovery responds to an interrupted or invalid publication.
Identify the failed attempt and preserve unrelated assets and healthy
committed successors. Remove only demonstrably owned, unreferenced partial
assets under the existing cleanup authority. An attributable invalid
successor may be restored automatically only through the existing bounded
same-run recovery path.

Public delivery lag, notification failure or an unsuccessful later rerun
does not by itself establish an invalid authoritative head.

Deliberate rollback is a separate owner-authorized operation and may
restore an earlier verified signed generation even when the current head
is healthy. Record the intended source revision, reason for rollback,
current authoritative head and expected package distribution. Use the
existing protected restoration dispatch and its exact revision, ancestry,
signature, asset availability, conditional commit and public verification
requirements. Hold competing writers and obtain fresh authorization if
the admitted state changes.

A rollback changes distribution state; it does not erase publication
history. It is not an automatic downgrade of already installed packages.
Review the client consequences separately. Do not infer deletion
authority from successful restoration or automatically retry a failed
restoration.

## Automatic candidate reconciliation (R07)

The scheduled reconciliation controller runs hourly at minute 47 UTC.
This is the primary automatic reconciliation path. GitHub scheduling
can be delayed, so the cadence is not a guaranteed closure deadline.

The successful publisher `workflow_run` trigger remains an opportunistic
fast path. R07 isolated qualification reproduced missing completion-event
delivery for a publisher dispatched with the repository workflow token,
while the owner-dispatched control delivered the event.

The hourly schedule does not introduce new credentials or expand
workflow permissions. All trigger paths retain the same evidence checks,
serialization, production revision guards and receipt verification.
Candidate closure still requires verified protected publication.

The owner may manually dispatch the existing reconciliation controller
when scheduled delivery is delayed. Repeated execution must not create
duplicate receipts or reopen completed candidates. Do not redispatch
a publisher merely because candidate reconciliation is delayed.

## Exceptional manual candidate reconciliation (R06)

Prefer the registered guarded reconciliation workflow. Manual closure
is an exceptional owner-reviewed operation after separately authorized
production activation; these instructions authorize no current writes.

Establish the exact candidate issue, approved source, canonical title,
approval state, merged source-selection PR and admitted infrastructure
revision. Establish the successful publication run and exact completed
attempt using independent hosted job and publication evidence. Verify the
matching publication receipt, source identity, artifact identity and
available package digest evidence. A comment, successful unsigned build
or overall workflow status alone is insufficient.

Inspect existing receipts before recording a manual closure. Do not
impersonate the automation's bot-authored receipt marker or overwrite
conflicting evidence. Record the issue, package, candidate, selection PR,
revision, run and attempt, verified receipt and reason for manual action.
Identify the owner as the author of this manual decision.

Immediately before closure recheck the issue identity, approval state,
main revision and publication evidence. Stop on ambiguity or competing
changes. After separately authorized closure, read back the issue and
verify the completed state and retained evidence.

Historical publication is distinct from current distribution. A later
rollback, superseding release, failed rerun or expired unsigned artifact
does not automatically invalidate a previously verified publication.
Missing evidence needed to establish that historical success requires
owner review, not an invented receipt or another publication attempt.

## Migration approval evidence

Use a verified `inspection` run at the intended main revision. In Actions, download `migration-approval-inventory-<run attempt>` and extract `approval-inventory.json`. Check that the run's actual process exit was zero and its result contains `migration_verified: true`, `outcome: inspection` and the intended `approved_revision`.

The JSON object has a `sources` map keyed by historical release tag and a `destination` value for `arch-repo`. Each inventory is a two-element array containing the release ID and an asset map keyed by exact name. Each asset has `id`, `size`, `digest`, `state`, `label` and `public_url`. The source map includes empty releases and the destination includes support and incomplete assets. The artifact contains the compact, key-sorted JSON bytes with ASCII escapes and no trailing newline. The callable hashes these bytes from its admitted snapshot and exports them after verifying the final observations. The existing response, release, asset and source-byte bounds govern the export. URL fields are null or canonical public release asset URLs. If a URL violates that rule or the evidence file is unavailable, the inspection outcome remains visible and the artifact is unavailable for copy approval.

Review the complete inventory against the accepted source and destination identities, the sanitized authenticated plan, and the exact names of any already-present, incomplete or unrelated assets. Compute the digest of the extracted file before approving copy.

```sh
sha256sum -- approval-inventory.json
```

The digest must match the result's `observed_inventory_sha256` and the plan's `inventory_sha256`. Use that digest with the same exact main SHA in the copy dispatch. An inspection whose artifact is absent, expired or mismatched requires a fresh verified inspection before approval. The artifact expires after 14 days. The copy independently recomputes the approval digest and checks the legacy writer hold.

## R07 transition proposal

Use a staged integration on main. Keep the production definitions of all thirteen reused `publish-*.yml` paths and `maintain-package-history.yml` in the pre-bootstrap migration revision, together with the complete legacy dependency closure. Preserve every required local action, directly or transitively invoked script and module, and required configuration, recipe, patch and public verification input. The production comparison is commit `154947b58380af8e309cafd454484d2e8988966f`. R06 must qualify live workflow identity and state for the staged approach. [GitHub workflow registration and state API](https://docs.github.com/en/rest/actions/workflows?apiVersion=2022-11-28) · [Default-branch dispatch registration](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)

R04-D removes superseded executable infrastructure from the final candidate. Constructing the staged production revision with its complete legacy dependencies and qualifying that revision remain explicit R06/R07 obligations before production migration.

1. Resolve pending legacy publication and pruning recovery under its current authority while the existing recovery path remains available. Verify the final legacy signed metadata and release state.
2. Hold administrative, manual and other writers, including automation outside the shared concurrency group. Keep the hold through verified migration and the owner-authorized handoff.
3. Capture the fourteen production path-to-workflow-ID bindings, manually disable those registrations, and verify that each reports `disabled_manually`. Drain all associated runs in `queued`, `in_progress`, `waiting`, `pending` and `requested`. Preserve the IDs, state and drain evidence.
4. Register migration on default-branch main with its admitted runtime, public key and local action. Verify the fourteen legacy definitions and their complete required dependency closure in the staged revision. Re-observe all fourteen exact IDs, their disabled states, and the drain after registration. Require fresh authorization and verified registration evidence if an identity or disabled state changes. Keep the approved main revision stable from inspection through copy.
5. Inspect with `migrate=true`, `copy=false`, `writers_quiesced=false`, the exact main SHA and `inventory_sha256=inspection-only`. Independently review and hash the canonical inventory from that inspection.
6. With the writer hold in force, the owner authorizes copy with `migrate=true`, `copy=true`, `writers_quiesced=true`, the same exact main SHA and the verified SHA-256. The callable checks the fourteen disabled and drained registrations at preflight, before each upload and at terminal verification. Reinspect and obtain fresh approval after a nonzero or unresolved copy.
7. Require a verified copy outcome of `verified_completion` or `already_migrated`. Verify the copied pairs, still-current legacy references and untouched historical originals. Confirm throughout migration that `repo-metadata` is absent.
8. Obtain separate owner authorization to bootstrap `repo-metadata` from the verified signed legacy state. Verify public metadata delivery and all package references. Under separate activation authority, install the replacement publisher definitions on their reused paths. Observe the actual workflow IDs and states after replacement and enable the intended publisher registrations only at that gate. Restoration and maintenance refer to the bootstrapped metadata and remain subject to their own protected admission.
9. Transition clients and verify metadata origin, signature validation, package downloads and normal upgrades. Keep the legacy originals and four metadata assets, manifest and public key available during the compatibility period.
10. Under separate cleanup authority, verify rollback and client requirements, clean up retired support and history where allowed, and retire legacy maintenance. Apply the R04-D removals at the authorized post-migration stage.

## Retirement of temporary migration infrastructure (R06)

The migration workflow, its approval inventory handoff and the legacy
writer hold machinery serve the qualified transition, not permanent
package publication. Keep them available until verified migration,
metadata bootstrap, replacement publisher activation, client transition
and the separately approved rollback/compatibility window are complete.

Before retirement, record the verified migration result and inventory,
legacy and replacement workflow identities and states, signed metadata
heads, retained rollback generations, client endpoint transition evidence
and any unresolved assets or references.

Demonstrate that remaining runtime workflows, recovery procedures,
maintenance, tests and operational documentation do not depend on the
temporary migration implementation. Inventory its complete dependency
closure before removing anything. Preserve shared modules and fixtures
that remain required by other operations.

Retirement requires a separate owner-authorized change and qualification
of the resulting revision. Do not remove legacy compatibility assets,
disable recovery paths, delete historical evidence or revoke shared
credentials merely because migration completed. Handle those changes
under their own verified dependency, retention and authorization rules.
No retirement date or production mutation is authorized by this document.

## R06 qualification

- On disposable resources, exercise required owner approval, main deployment branch policy, disabled administrator bypass, shared queue behavior, exact checkout and typed event binding. Capture the actual active job names, IDs and run/attempt shapes. Verify that an omitted maintenance nomination is empty and that inspection carries the explicit `inspection-only` marker in both the typed inputs and dispatch event. [GitHub deployment protections](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) · [GitHub concurrency behavior and queue capacity](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)
- Identify and verify the required legacy dependency closure at the exact staged revision. Measure whether adding a new default-branch dispatch, replacing definitions on reused paths, or later retiring the maintenance definition changes registered IDs or manually disabled state. Verify actual disablement and draining across all five status queries, including pagination, before qualifying the R07 staged sequence.
- Exercise the authenticated and public transport bounds with service responses, including inconsistent quota telemetry and actual rate-limit responses, public convergence, lost responses and interruption. Confirm exact-ID maintenance and copy-only upload behavior. Exercise the migration signal deadline, including recovery of partial evidence during the post-operation window.
- Account for traffic, wall time and storage outside callable budgets, including runner/container and package setup, checkout, approval/run overhead, Pushover, artifact upload and download, and max-size plan/result logs, step outputs and summaries. Verify a downloaded inspection artifact reproduces the approved SHA-256 and that reporting, notification or artifact upload failure leaves the callable result independent. Confirm the 120-minute migration budget on actual hosted runners.

## Approval notification independence (R06)

The exact unsigned candidate artifact ID is checked in the required validation
job before the protected publisher is eligible. The optional readiness alert
runs only for a main-branch publication request and does not authorize or gate
signing. A delivery failure remains visible in its job and can make the overall
Actions run fail even when the protected publication succeeds. The ledger uses
exact completed-attempt evidence, the successful mandatory artifact-ID step,
and the successful protected publication job to recognize that outcome; other
failed required jobs or ambiguous publication results still require review.
Historical workflows retain their original classification rules. The owner must
review the Actions evidence and approve the protected environment regardless of
notification delivery. Do not retry publication merely to resend an alert.

## R06 accounting and proportionality

### Historical operation measurements

The following are component-wise observed maxima from 17 historical
instrumented scenarios. They are not complete hosted-workflow totals,
and the maxima need not originate from the same scenario.

| Operation | Historical observed maximum REST / GraphQL / public |
| --- | --- |
| Publication | 39 / 2 / 100 |
| Restoration | 16 / 1 / 88 |
| Migration | 178 / 0 / 84 |
| Maintenance | 39 / 0 / 56 |

The historical callable ceilings were publication 99 REST, 2 GraphQL
and 364 public requests; restoration 23, 1 and 164; migration 308,
0 and 144; maintenance 115, 0 and 272.

The revised maintenance REST ceiling is 79 rather than 115.
The exercised two-deletion case uses 28 rather than 30 REST calls.
See the maintenance contract for terminal reserves and writer-hold
requirements. Historical measurements remain attributed to their
original implementations.

### Targeted simplification

Repeated complete inventory reads before each maintenance deletion
were disproportionate under a verified writer hold. Exact target
identity and metadata-head checks now protect each deletion, while
complete initial, preflight, ambiguous-response and terminal inventory
verification remain necessary.

Repeated family-wide issue discovery and repeated validation-history
censuses within one planning pass added avoidable traffic. Reuse
operation-local observations, but independently revalidate authority
before writes and on fresh reconciliation passes.

Notification delivery is not signing authority. A failed notification
must not erase successful publication evidence or force republication.

Exporting complete operator result and plan JSON as unused action
outputs added duplication and output-size pressure. Retain sanitized
logs, summaries, process outcomes and the consumed migration inventory
output instead.

The separate WezTerm metadata fetch duplicated source acquisition.
Version verification now uses the actual build source before compilation.
The isolated same-source experiment measured 0.958821 seconds for
the former preflight and 0.026912 seconds for the reused-tree check.
It avoided one explicit fetch and 6,215,296 bytes of Git pack storage.
These are single-run portable measurements, not total wire traffic
or end-to-end hosted build savings.

### Safeguards retained

Preserve conditional metadata commits, authenticated signed metadata,
exact asset identity, authoritative readback, bounded public convergence,
ownership evidence, preservation after ambiguous mutations, protected
references and sufficient terminal request capacity.

Do not replace these controls with blind retries or unrestricted cleanup.
No persistent ledger, recovery daemon, notification database, external
scheduler or generalized orchestration service is warranted.

### Outstanding complete-operation qualification

Callable budgets alone do not establish aggregate workflow bounds.
Account separately for discovery, pagination, historical attempts,
source selection, dispatch, reconciliation, issue closure, notifications,
artifact transfers, Git transport and runner setup.

Synthetic scaling observations and conditional request models must
remain distinguishable from actual service measurements. Synthetic reconciliation scaling is complete.
Aggregate hosted service-accounting obligations remain open. Opaque hosted-service traffic is not assigned a fabricated
finite request ceiling.

Production writer-transition and authority qualification remain
mandatory. No production activation follows from this accounting record.

### Reconciliation scaling measurements

The synthetic fixture uses one or three candidates per family,
100 unrelated historical runs per family, and two relevant
publication attempts per candidate.

| Families | Candidates | Planning REST | Closure REST | Repeat no-op REST |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 10 | 82 | 373 | 2 |
| 10 | 30 | 202 | 1073 | 2 |
| 25 | 25 | 202 | 928 | 2 |
| 25 | 75 | 502 | 2678 | 2 |
| 50 | 50 | 402 | 1853 | 2 |
| 50 | 150 | 1004 | 5655 | 3 |
| 100 | 100 | 804 | 3905 | 3 |
| 100 | 300 | 2008 | 12509 | 5 |

For this fixture only, with F families, C candidates and
P = floor(C / 100) + 1, planning costs 2P + 2F + 6C REST calls.
Closure including its initial plan costs
1 + planning + C(27 + 2P). The repeat no-op costs 1 + P.

The stress cases do not establish universal request ceilings.
Actual historical attempts, pagination and retained evidence affect
consumption. Expansion beyond the current registry requires new
aggregate qualification against applicable service quotas.

### Live read-only accounting

Against production revision 154947b58380af8e309cafd454484d2e8988966f,
the revised evaluator examined 124 historical runs across all 13
registered families. Validation and reconciliation consumed 17 REST
client invocations and 1,707,227 response payload bytes. Two additional
main-reference guard reads were outside that measurement.

Reconciliation required one issue-history request and found no
approved issues requiring closure. No live writes were performed.
All measured operations completed without blockers.

These observations do not establish complete hosted workflow traffic,
HTTP wire bytes, future history sizes or live mutation behavior.

### Final R06 validation and reconciliation budgets

The validation-history reader defaults to a 30-second subprocess
timeout. Standalone evaluation and controller-wide family evaluation
each receive an aggregate 200-invocation, 300-second history budget.

Both release-history evaluations in the release-approval process
share one allocation. Separate approval checks, dispatch and workflow
setup are outside that history allocation.

Reconciliation receives a shared 600-invocation, 900-second allocation
covering its planner, evidence rechecks and issue operations.
Individual requests receive at most 30 seconds.

Starting another issue requires at least 100 remaining invocations
and 120 remaining seconds. This is an admission threshold, not
a guaranteed terminal reserve for arbitrary history sizes.

Exhaustion stops processing. Previously verified closures remain
recorded. An interrupted receipt can be reconciled on a later run.
A sufficiently large inventory may require operator intervention.

The standalone duplicate reconciliation plan has been removed.
The actual initial closure plan is recorded before any writes.

For the earlier synthetic fixture, previous workflow demand was
1 + planning + closure, including the separate main-reference guard.
Revised unconstrained demand is 1 + closure.

| Families | Candidates | Previous demand | Revised demand |
| ---: | ---: | ---: | ---: |
| 13 | 13 | 591 | 485 |
| 13 | 39 | 1657 | 1395 |
| 25 | 25 | 1131 | 929 |
| 25 | 75 | 3181 | 2679 |
| 50 | 50 | 2256 | 1854 |
| 50 | 150 | 6660 | 5656 |
| 100 | 100 | 4710 | 3906 |
| 100 | 300 | 14518 | 12510 |

These are modeled demands before enforcement, not measured traffic.
The reconciliation callable admits at most 600 client invocations;
the external main-reference guard adds one separately counted call.

Client invocation counts are not HTTP wire-request counts.
Git processing, runner setup, action internals, artifact transfers,
other workflows and service-side behavior remain separate obligations.

Native qualification and operational activation remain outstanding.

### Unsigned validation job deadlines

All thirteen package families use the existing 120-minute
unsigned validation job deadline. This bounds job execution
but does not guarantee evidence upload after cancellation.
