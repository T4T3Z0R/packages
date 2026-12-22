# R03-C2 protected package-pool maintenance

The [reviewed C1 retention contract](package-pool-retention-r03-c1.md) remains the eligibility policy. C2 uses a complete inventory of the fixed `arch-repo` release and assesses one registered family per execution. The legacy `arch-history-<package>` archive and recovery workflows remain on their existing paths.

## Protected invocation

R04 must register `.github/workflows/maintain-package-pool.yml` with the job ID `maintain` and display name `Maintain signed package pool`. Use workflow dispatch from production `main`, the existing `arch-repo-publish` protected environment, and the same `arch-repo-publish` concurrency group as publication and restoration with cancellation disabled. The protected job needs `actions: read` and `contents: write` with its repository workflow token and a checkout with persisted credentials disabled. It uses the approved public key. Set an overall job timeout of 120 minutes, including setup, evidence acquisition, and final verification.

Call `pool_maintenance.run_maintenance(output=…, plan_output=…, root=…, inputs=…)` with a typed `maintain: true`, typed `delete`, exact `expected_revision`, exact `expected_current_head`, and a registered `family`. The optional `historical_revisions` input is a list of up to seven distinct lowercase 40-hex Git OIDs, each a strict ancestor of `expected_current_head`. R04 supplies the dispatch field as a JSON array encoded in a string and decodes it to a Python `list[str]` for the callable. Omission supplies an empty list. Admission checks the decoded dispatch list against the typed input in order before verifying nominations in OID order. `delete: false` performs protected inspection. Admission binds the repository name and ID, exact clean checkout and current main, workflow, active job, run and attempt, and dispatch payload. The environment supplies human authorization. The maintenance transport uses only REST requests. It exposes bounded release and metadata reads and a single ordered batch of exact-ID deletions.

## Protection and authentication

- Resolve the expected current Git revision and verify the exact four immutable metadata blobs with the R02 public keyring. Confirm that the public metadata branch serves those bytes. Verify that current, predecessor and legacy package references resolve against exact uploaded release assets including signatures.
- For an attributable R02 publication, require the single immediate parent as the recovery predecessor and independently verify its signed state and package references. For an attributable R02 restoration, establish the source by following the bounded immutable first-parent chain beyond the superseded head and finding an exact match of the restored metadata blobs. Continue through repeated restorations and require the previous distinct signed state behind the recovered publication. The successful restoration and exact earlier source justify bypassing the superseded head. A failed signature, unavailable revision, incomplete tree, unknown transition, or missing referenced asset supplies no such justification. A bootstrapped head with no distinct verified predecessor yields no deletion plan. A later normal publication may use a verified bootstrap revision as its distinct predecessor.
- Legacy protection is mandatory. Verify the four release metadata assets against the same signed DB and file-list contract and bind them to their exact release identities. Check their public bytes at preparation, preflight and successful termination. Classify those four assets, `SHA256SUMS`, and `t4t3z0r-package-signing.asc` as support assets. Other unfamiliar assets remain visible in unresolved inventory. Support assets occupy capacity and are excluded from ordinary retention. Retirement requires separately approved transition evidence in a later step.
- Verify every nominated snapshot before deletion, including its ancestry comparison, immutable Git blob identities and metadata signatures. The eight distinct revision slots cover current and predecessor protection, restoration tracing, nominated evidence and automatic first-parent inspection. A nomination that overlaps protection reuses its revision slot. Nominations that exceed the slots available after protection stop the operation. Use the verified snapshots and bounded earlier signed evidence before downloading original packages. When direct evidence exceeds six pairs or 2 GiB, or an orphan lacks both its counterpart and suitable signed evidence, the report supplies exact unresolved IDs for individual operator review. Resolving those cases needs a separate authorized action.

## Execution and outcomes

Build and optionally emit the deterministic plan before mutation. Its protected revisions, families, exact generation identities, release binding and batch asset IDs are evidence for this execution only. Recheck main, metadata head, public metadata, exact legacy support bytes, the complete release inventory, and capacity for the proposed batch and terminal verification. Under the verified writer hold, before each deletion read the next exact authorized asset ID and compare its complete parsed identity to the planned record, then recheck the metadata head as the last read before sending the exact-ID DELETE. The complete preflight and final inventories remain mandatory. Continue with the same plan and an operation-local expected inventory minus confirmed deletions.

On an ambiguous response, inspect the full inventory once. If the target is absent and the inventory is exactly the planned state minus that one ID, record the deletion and run terminal verification. Stop the batch even when that lost response reconciles. If the target remains, preserve its identity as uncertain because the original request may still be in flight. Any foreign inventory change or competing head stops execution. Neither the response handler nor a later execution retries an old DELETE from the report. The next execution requires fresh admission, signed proof and C1 expiration eligibility for a remainder. A successful final check confirms the expected inventory, all protected references, public branch and legacy bytes, approved main, and the exact metadata head.

The result distinguishes `verified_completion`, `verified_noop`, `blocked`, `partial_maintenance`, `unexpected_competing_state`, `admission_failed`, and `precondition_failed`. Only the two verified outcomes exit zero. A verified inspection is a no-op with reason `inspection_only` and can still show a proposed batch. Reports give fixed reason codes, exact confirmed and uncertain asset identities, unresolved records, release capacity and request counts. They omit tokens, download URLs, service response bodies, and subprocess diagnostics.

R04 should record the plan and final result in the maintenance job log, include outcome, protection revisions, confirmed and unresolved IDs, free slots, and owner attention in the workflow summary, and send the maintenance notification independently of candidate publication notifications. Treat an interrupted job without a final result as unresolved. Candidate publication evidence and restoration outcomes have their own contracts.

## Request and resource accounting

| Authenticated REST path | Maximum calls |
| --- | ---: |
| Admission attempt, jobs, main | 3 |
| Initial metadata ref, up to eight commit/tree pairs, up to seven nomination comparisons, initial inventory | 28 |
| Preflight inventory, main and ref | 6 |
| Up to 12 exact target checks, ref checks and DELETEs | 36 |
| Final inventory, main and ref, including reconciliation of a lost final DELETE reply | 6 |
| Total | **79** |

Inventory costs one release lookup and up to three asset pages. The 79-call ceiling fits the exercised 300-asset case with eight revisions, seven nomination comparisons, 12 deletions and a lost final reply. The two-deletion, one-page case without nominations uses 28 REST calls. Reserve the final six calls before mutation and count each attempted request. No dedicated quota query or remote quota gate is used; the five quota headers remain diagnostic evidence. A confirmed DELETE remains recorded if final verification is blocked. An ambiguous DELETE remains uncertain if service access or the local request budget cannot support reconciliation. Maintenance makes no GraphQL requests.

One public convergence window uses at most 40 rounds of four raw metadata URLs. Preflight and final public branch checks add eight raw reads. Up to eight immutable revisions allow 32 more raw reads. Raw reads follow zero redirects. The 12 legacy asset transfers and at most six direct package/signature pairs can follow two redirects per asset. The combined ceilings are 272 public requests and 48 followed redirects. The body allocation is 50 metadata sets, three legacy sets, and 2 GiB aggregate direct transfer, totaling 3,927,605,248 bytes plus up to 224 overflow-detection bytes. Metadata sets contain at most two 16 MiB archives and two 16 KiB signatures. Each direct archive is limited to just under 2 GiB and each signature to 16 KiB. Temporary payload disk occupancy is bounded by one metadata set or one original pair, plus the private public keyring and a copy of the retention policy.

Raw metadata, legacy assets and individual package signatures have 15-second public transfer deadlines. Direct archives have a 180-second deadline including redirects. Direct bodies stream into private files and are hashed before authentication. The existing public reader prevents another transmission while a timed-out worker is still active. R02 native tool limits apply to each invocation, including 60 seconds for GnuPG, 30 seconds for archive inspection, and 15 seconds for each native version comparison. C2 additionally uses 30-second local Git limits. The retained inventory, revision and pair limits bound the number of native calls. REST's 30-second socket timeout limits inactivity and the R04 overall timeout limits the whole job.

GitHub inventory pages, refs and individual deletion requests are separate operations. The protected workflow's shared concurrency serializes participating writers. Exact-target maintenance requires verified writer-transition and quiescence evidence before production activation. The queue alone does not establish that hold. Unrelated inventory changes may be detected at terminal verification. An independent writer can still race a read and DELETE, public delivery can lag, actual rate limits can interrupt requests, and runner interruption can leave partial results. Consolidated Arch CI must execute C1's native tests and C2's real GnuPG and native-version maintenance test. Separately authorized service qualification must verify the protected deployment contract, GitHub pagination and actual rate-limit failures, public and legacy delivery, and ambiguous deletion handling with disposable resources. Migration budgets and legacy retirement belong to later work.

## Capacity planning and scalability (R06)

The accepted registry baseline is 13 package families and 30 supported
package identities, comprising 19 required and 11 optional outputs.
Package identities are not release asset counts: an archive and its
detached signature occupy two asset slots.

Account for actual support assets, split-package outputs, retained
generations, incoming staging assets, incomplete uploads, unresolved
inventory and exceptional protected historical references. Do not assume
optional outputs are absent or all generations contain identical sets.

The current internal inspection ceiling remains 300 release assets.
The service ceiling recorded at R06 reconciliation is 1000 assets per
release; verify the current service limit before qualifying any expansion.

| Observed occupancy | Planning action |
| --- | --- |
| Below approximately 250 assets | Retain existing architecture |
| Approaching 250 | Qualify a possible increase to 500 |
| Approaching 450 | Qualify a possible increase to 750 |
| Approaching 700 | Evaluate release partitioning |

These thresholds trigger engineering review, not runtime behavior.
No increase is authorized by this document. Preserve the current
retention policy, protected references and terminal request reserves.

Before raising capacity, qualify all affected inventory pagination,
release and asset validators, authenticated and public request budgets,
byte limits, staging, recovery, maintenance and migration behavior.
Include full inventories, partial final pages, ambiguous responses,
competing changes and sufficient headroom for terminal verification.

Do not reduce retention or delete protected assets to meet a capacity
target. A blocked capacity admission requires owner review.

The 79-call maintenance REST ceiling is specific to the present
300-asset contract. The exercised two-deletion case uses 28 REST calls.
Neither number represents the total traffic of the hosted workflow.
Runner setup, checkout, notification and evidence transport are
separate accounting categories.

Discovery and reconciliation must be assessed at 10, 25, 50 and 100
families. Distinguish synthetic measurements, source-derived conditional
models and observed hosted service behavior. A fixed-size issue census
does not demonstrate complete workflow scalability. Historical runs,
attempts, comments, artifacts and pagination also contribute costs.

Expansion decisions require actual occupancy and aggregate request,
duration and transferred-byte evidence. Defer staggered scheduling and
broader architecture changes until after R07. Release partitioning,
if later justified, must preserve signed metadata references, exact
asset identity, retention, recovery and writer authority.

No new scheduler, persistent state store or orchestration service is
required for the current capacity policy.
