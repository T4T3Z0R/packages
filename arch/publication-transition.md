# W02-D publication transition and the W03 interface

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
| During execution and on completion | Expected asset records start with the complete predecessor. Each accepted upload adds the independently confirmed response ID and observed asset record. Each accepted deletion removes its exact original record. Completion returns the digest of the verified successor snapshot and the bound archive receipts. |

The authorization binds the run and attempt, producer artifacts and transport
manifest, the applicable source and policy fingerprints, the approval generation
and environment, retention for the eligible outputs, and the signing subkey.
The displacement binds ordinary mode, the released predecessor digest and the
protected authorization digest. Its ordered output entries include package name,
native full version, architecture, filename, exact transport bytes, and the
original package and signature records when present. Asset names are keys in the
record maps. Each record carries ID, size, SHA-256, upload state and update time.
Metadata deletion authority is limited to the five original metadata assets.

## Execution invariants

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
   archival and before the first rolling write.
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
authorization guards for archive upload, compatible journal recovery and
post-publication pruning. Protected historical maintenance supplies its own
guard for existing historical pruning journals.

## W03 integration

W03 must bind a durable transaction identity and operation mode to the protected
authorization generation, predecessor digest, intended transition digest and
exact archive evidence. Durable progress must bind each operation index, target
or confirmed upload ID, and expected post-operation snapshot to that transaction.
The current runner-local anchor, in-memory transition and completion output
provide input to that design. They confer no durable resume or rollback authority.
W03 owns persisted intent, interruption handling, exact resume and separately
authorized rollback. Historical pruning recovery uses its own existing authority.

Mandatory pre-deletion preservation and long-term retention are separate
requirements. The configured default remains zero. With zero retention for a
displaced output, ordinary publication stops before archival or rolling mutation.
W03 and production reconciliation must establish an explicitly approved durable
preservation mechanism or policy for such an output before allowing displacement.
Retention counts and ordinary version ordering require their existing approval
paths. This branch implementation is pending independent review and native CI.
