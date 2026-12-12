# Protected publication transition and durable preparation

The protected publisher uses this interface for ordinary publication. The existing
approval, serialization and native full-version advancement rules apply to every
output in the eligible family. A first publication requires explicit owner
acceptance and a verified rolling repository. A newly added optional output in an
existing family has no original pair. A previously published optional output
must advance with the rest of the family.

## Evidence available at each phase

| Phase | Schema 1 evidence |
| --- | --- |
| Before signing | `live-predecessor/state.json` contains the protected `authorization`, complete rolling `snapshot`, signed predecessor package membership in `live`, verified `candidates`, and derived `displacement`. The GitHub Actions runner carries the SHA-256 of the bounded canonical file to later steps as `W02_PREPARED_SHA256`. |
| After assembly | `assemble_intent()` binds the displacement digest, exact rolling repository, tag and release ID, complete `successor` name/size/SHA-256 map, exact `preserved` asset records and ordered `operations`. Delete entries carry the full original asset record. The intended bytes include the new package signatures, both databases and their detached signatures, the checksum manifest, and the preserved key. Local inode seals are specific to the executing process. |
| After archival | Each archive receipt carries the intent digest, package identity, original pair digest and `historical` repository, tag, release ID and exact asset records. The signed pair bytes are read back by asset ID and verified with the pinned signing fingerprint. The receipt can be rechecked against the correct original and fresh historical observations. |
| After durable preparation | The recovery release holds an immutable preparation record, exact copies of the five original metadata files, and a prepared record binding their confirmed asset IDs and the historical archive receipts. |

The authorization binds the registered workflow and active publisher job IDs,
the run and attempt, producer artifacts and transport
manifest, the applicable source and policy fingerprints, the approval generation
and environment, retention for the eligible outputs, and the signing subkey.
The displacement binds ordinary mode, the released predecessor digest and the
protected authorization digest. Its ordered output entries include package name,
native full version, architecture, filename, exact transport bytes, and the
original package and signature records when present. Asset names are keys in the
record maps. Each record carries ID, size, SHA-256, upload state and update time.
Metadata deletion authority is limited to the five original metadata assets.

## Preparation and transition invariants

1. Verify archive staging against the original signed bytes and assembly metadata.
   Verify the complete assembled membership, transport and carried-forward bytes,
   pinned key, checksum manifest, exact signatures and both repository databases
   before any historical or rolling mutation.
2. Preserve each displaced pair in its approved per-package historical release.
   Before any historical mutation, bind the destination to the publication
   repository, expected per-package tag, canonical release URL, distinct release
   ID and complete observed asset inventory. Upload pruning journals and archive
   assets to the bound release ID.

   Load any pending journal by exact asset ID. Bind its canonical contents, asset
   record and validated deletion progress to that inventory. Stop before recovery
   if any authorized deletion, including a completed target, conflicts with
   either preservation filename or an existing preserved asset ID. Compatible
   recovery executes the same validated authority. Before continuing, require the
   entire destination inventory to equal the journal's original inventory minus
   all authorized deletions, with the exact journal asset removed. Separately
   authorized historical recovery remains available for an incompatible journal.

   Verify partial uploads by ID and digest before adding missing assets. The
   independently read receipt must match the exact asset IDs accumulated during
   archival, followed by another check of the complete expected inventory.
   Run the full protected authorization and original predecessor check again after
   archival and before durable preparation. Recheck the exact archive
   identities before preparation and independently download and verify the
   signed pairs again at the final durable boundary. Verify the active
   preparation and its required bytes before admitting any rolling write. W03-B stops after
   preparation. Steps 3–5 describe the ordering W03-C/D must enforce.
3. Upload the candidate packages and signatures first. Install the checksum
   manifest and files metadata, then install the main database signature and
   publish the main database payload last. Each metadata replacement first
   deletes the authorized old asset by ID, then uploads the new asset to the
   authorized rolling release ID. The pinned public key keeps its original ID.
4. Require the complete expected release and asset records at every transition.
   Confirm each upload by its response ID, complete resulting inventory and exact-ID
   byte readback. Recheck current approval, policy, candidate bytes, archive
   identities and local seals before further mutations. Preserve both sides of
   every old pair until the new repository metadata has been installed and
   verified. Recheck the exact signed archival evidence before each old asset
   deletion.
5. Verify the complete successor, including preserved asset IDs, exact new asset
   records, metadata bytes and signatures, before historical pruning. Existing
   pruning journal rules and exact newly archived pair protection apply during
   maintenance. The journal continues to govern historical pruning recovery.

GitHub exposes one mutation per asset. Between deletion and upload there is a
gap for that metadata asset. A client may briefly see mixed database/signature
generations, a checksum manifest for the incoming generation, or a cached old
database that references packages already removed by the time it is used.
Interruption can extend these windows. External writers and revocations can race
the last observation and the API operation on either release despite workflow
serialization. The executor stops on ambiguous responses or observations and
leaves observed remote assets in place for reconciliation.

## Protected historical maintenance

The inspect job reads historical inventories and pending journals with
`contents: read`. The recover job uses `contents: write` for exact historical
asset deletions and `actions: read` for registered workflow, run attempt, job
and deployment review evidence. Both jobs declare the shared
`arch-repo-publish` concurrency group, `cancel-in-progress: false` and
`queue: max`. The runtime gate verifies the protected environment and owner
review. Actual GitHub serialization and protection enforcement require
service qualification.

Recovery admits only the exact registered maintenance workflow, its named
active recovery job on attempt one, and a `recover` dispatch on production
`main`. The checkout and workflow must match the active run revision. The
approved revision must equal current `main` on both sides of the deployment
review check. Historical recovery has no candidate fingerprint contract, so an
unrelated commit also invalidates its approval for execution. Ordinary
publication continues to compare applicable fingerprints.

Recovery uses the retention policy from that exact revision. Each deletion,
including journal removal, refreshes the same run, job, environment and owner
approval and rechecks retention before validating the exact journal and its
expected progress. The existing journal supplies the complete historical
release and asset identities. History without a journal remains read-only,
including history above its retention limit. Package-specific inspection
failures remain diagnosable. An admission failure or an unconfirmed recovery
operation stops further mutations across the maintenance run. A later
authorized run must reconcile the observed state with the exact journal.

The standalone `publish-history.py` command supports read-only archival
verification and pruning plans. The shared publisher supplies explicit
authorization guards for archive upload and compatible journal recovery.
Protected historical maintenance supplies its own guard for historical
pruning journals. The shared recovery guard also checks for an idle
recovery release at journal creation, before each historical deletion and
before journal removal. This includes recovery inside archival and applies
regardless of how many authorized journal targets have already been deleted.
Protected historical maintenance fully admits one idle recovery inventory
when it reaches its first journal. It compares each later observation in
the same execution with that exact inventory. A change or unavailable
observation stops further mutation, including on subsequent journals.

## Durable preparation record

The protected writer requires the repository name and numeric ID and the
numeric ID of the provisioned `arch-publication-recovery` release. The
release endpoint must return that ID, the expected tag and its canonical
repository URL. W19 supplies the production release ID and enforces writer
exclusivity. Isolated callers supply disposable identities directly in their
test harness. The production shell and workflow use the checked-in identity.

Schema 1 uses the existing sorted, compact canonical JSON encoding and
rejects duplicate keys and unknown fields. All names use the prefix
`w03-<transaction SHA-256>-`. The hash input is the bytes
`packages/rolling-publication-recovery/v1`, a NUL byte, and the canonical
immutable intent. The intent includes the protected origin and candidate
evidence, repository and both release identities, the complete verified
predecessor snapshot and native package membership, candidate membership,
and the complete authorized successor transition. The predecessor snapshot
is also the exact restoration content target. Archive and recovery upload
IDs are bound after their assignment.

| Asset suffix | Durable purpose |
| --- | --- |
| `preparing.json` | Commits the immutable intent before preservation uploads. Its presence reserves the transition while preparation is incomplete. |
| Original metadata filename | Preserves the exact original bytes of `SHA256SUMS`, `t4t3z0r.files.sig`, `t4t3z0r.files`, `t4t3z0r.db.sig` and `t4t3z0r.db`. |
| `prepared.json` | Binds the transaction, exact preparation asset, all five confirmed recovery assets and the independently verified original signed historical pairs. |
| `terminal.json` | Structural reader contract for W03-C/D. It binds the exact prepared asset, claimed outcome (`published` or `restored`) and final snapshot recorded by the future verified writer. |

Unchanged pairs and the pinned key are carried by exact live identities.
Displaced pairs retain their original signatures and digest and bind exact
historical release and asset identities. The publisher checks the staged W02
predecessor metadata against its snapshot, reads each recovery asset back by
ID, and revalidates durable preparation and the historical signed bytes
before returning. A recovery release inventory must be stable across
inspection. Preparing and pending transactions block new publication and
historical mutation. Malformed, unavailable, orphaned or competing evidence
also blocks those paths. A structurally valid terminal receipt is exposed
as unverified evidence and leaves the transaction pending. W03-B still
requires all five payloads. Terminal resolution and attributable cleanup
require W03-C/D verified completion under bounded protected authority and
W19 writer enforcement. The future terminal reader will rely on durable
verification evidence from the authorized writer. This allows historical
receipts to outlive the corresponding generation on the rolling release.

Upload failures stop the execution. A persisted preparation or payload
without complete confirmation remains discoverable through the inventory.
A complete prepared record whose response was lost is conservatively
pending when it can be read and validated. An unavailable or starter asset
keeps the boundary closed. An upload that leaves no remote asset has no
durable footprint. W03-B issues one request per upload and has no recovery
retry, adoption or cleanup path.

GitHub allows 1,000 assets per release, each under 2 GiB. Repository policy
uses the smaller W02 512 MiB file ceiling, the 4 MiB receipt and API
response bounds, and an 8 GiB aggregate budget for recovery storage.
Preflight budgets two preparation records and the exact five payloads.
Each authorized forward upload reserves one identity record. Each exact
original deletion reserves one identity record for a possible restoration
upload. One additional record is reserved for outstanding ambiguity and
one for terminal evidence. Byte admission budgets the actual preparing
record, plus the 4 MiB bound for the prepared record and every reserved
record. At the six-output replacement maximum this means 17 forward and
17 restoration upload identities, 43 total recovery assets and 37 bounded
records besides the exact preparing bytes and five payloads. The rolling
count permits all candidate package and signature assets to coexist with
the predecessor while metadata replacements reuse their existing names.
W03-C/D must fit their write protocol within these reservations. W10 owns
receipt retirement. W19 owns production provisioning and service admission.
[GitHub release storage limits](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases#storage-and-bandwidth-quotas)

## Integration boundary

W03-B stops the shared publisher after verified preparation, with a
non-success exit and the transaction ID. The publication wrapper propagates
the exit and the workflow success summary is gated on successful publication.
W03-C owns reconciliation,
exact upload attribution, protected admission for restoration, and restoration
under current authority. W03-D owns verified remote and client completion
and the durable terminal receipt before independent maintenance. W03-E
owns explicit historical rollback admission into the shared boundary.
W10 consumes verified durable evidence and owns the later retention
interface. W19 owns production storage, service capacity, and enforcement
of the protected writer boundary. GitHub inventory reads and asset writes
are separate operations and rely on the existing shared workflow
serialization and actual exclusive writer enforcement.

Historical retention counts remain under their W02 policy. Zero retention
for a displaced output stops publication before archival. Native CI and
independent review are required before acceptance of this implementation.

## W02 rolling execution regressions to requalify

These requirements come from the accepted W02 publisher and integration
fixtures. Tests that now exercise preparation cover that boundary only.
Resume the rolling assertions when the corresponding W03-C/D execution
paths are available.

| Accepted W02 case | Deferred behavior and qualification owner |
| --- | --- |
| `assert_success()` in `test_exact_single_replacement_and_metadata_order`, `test_batch_upload_order`, `test_optional_companion_replaced_and_new_optional_is_distinct`, and `test_first_publication_does_not_need_durable_archive` | W03-C/D execute the package-first and database-last sequence for single, batch, optional replacement/addition, and first publication, with exact original-ID deletion. Assert the complete installed inventory, unchanged key and unrelated IDs, fresh authorized IDs and byte readback, post-archive authority, verified successor evidence, and applicable maintenance after completion. |
| `test_partial_history_resume_preserves_existing_identity`, `test_nonconflicting_recovery_preserves_exact_existing_pair`, `test_recovery_then_partial_archive_can_resume_missing_signature` | W03-C/D carry the same archived package and signature IDs from partial archival or compatible historical journal recovery through exact live displacement and completion. Preparation tests retain the archive and journal checks. |
| `test_newer_publication_blocks_an_older_approved_candidate_before_signing` | W03-C/D install and verify the newer generation through the publisher before exercising the older candidate's pre-signing refusal. W03-B supplies a synthetic installed generation to the W02 signing guard. |
| `test_duplicate_remote_names_ids_or_incomplete_inventory`, `test_changes_after_prior_confirmation_are_checked_at_next_boundary`, `test_same_name_replaced_live_assets_and_unexpected_intermediate_state` | W03-C re-inject duplicate IDs/names, missing or unavailable inventory, unexpected assets, and same-name new IDs after confirmed rolling operations. Reassert refusal of the next write for displaced package/signature, metadata, unrelated assets, and archive changes. |
| `test_same_name_archive_replacement_or_disappearance_prevents_live_deletion` and the late history branch of `test_changes_after_prior_confirmation_are_checked_at_next_boundary` | W03-C recheck the historical pair before live displacement after successor metadata upload. A same-byte replacement ID, missing asset, changed digest, corrupt bytes, or changed release must leave the live predecessor pair undeleted. |
| `test_collision_between_observation_and_upload_is_not_adopted`, `test_unrelated_response_id_does_not_authorize_upload_result` | W03-C exercise the rolling candidate upload race and mismatched response ID. Foreign IDs and same-name assets require exact attribution before any adoption or further write. |
| `test_unconfirmed_mutation_response_never_retries_or_cleans_up`, `test_failure_at_each_rolling_upload_or_delete_stops_next_operation` | W03-C inject ambiguous and rejected candidate uploads, metadata deletes and uploads, database publication, and both displacement deletions. Confirm the ordinary writer stops without blind replay or cleanup and the recovery path reconciles actual state under current authority. |
| `test_revocation_during_archival_and_later_boundaries` | W03-C re-inject revoked authority after candidate upload, during metadata replacement, after main database upload, and between displaced package and signature deletes. The archival and preparation cases still run in W03-B. |
| `test_replaced_metadata_at_delete_boundary_cannot_be_deleted_by_name` | Explicit W03-B skip. W03-C confirm the exact-ID delete fails safely when the authorized metadata ID is replaced immediately before the request. |
| `test_final_successor_mismatch_blocks_pruning`, `test_pruning_failure_reports_verified_live_successor` | Explicit W03-B skips. W03-D reject a changed final database ID before verification and pruning. With verified completion, preserve the durable outcome on pruning errors or unexpected pruning results, and assert the exact preserved pair and maintenance ordering formerly checked by the publication fixture. |
| `test_isolated_signing_and_publication` | W03-C/D restore the native first-publication success case with real signing, complete rolling membership, database payload uploaded last, keyring cleanup, and zero archival pruning. W03-B exercises native signed-predecessor preparation and the propagated nonzero exit. |
