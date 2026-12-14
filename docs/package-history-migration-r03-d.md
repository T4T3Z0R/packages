# R03-D historical package migration

## Scope and production baseline

The production baseline at `154947b58380af8e309cafd454484d2e8988966f` archives displaced pairs in `arch-history-<package>` before replacing live assets. It can complete a partial pair, recovers journaled pruning, and prunes eligible history after live publication. R02 publishes signed metadata revisions against a unified release and retains predecessor assets. Its staged-upload cleanup and metadata restoration have their own authority. R03-C2 authenticates historical pairs, protects current, predecessor and legacy references, and can delete an approved batch by exact ID. R03-D uses those inventory, signature, transport and protection checks with a copy-only profile. Its sole mutation is a file upload to the existing `arch-repo` release. [R02 publisher](package-publisher-r02-d.md) · [C1 retention](package-pool-retention-r03-c1.md) · [C2 maintenance](package-pool-maintenance-r03-c2.md)

R03-A observed repository ID `1345506543`, destination release ID `377187874`, 28 signed current packages with 56 assets, and six support assets. It observed 20 historical releases, of which 16 were empty. The five pairs occupied 76,735,447 bytes, about 73.2 MiB.

| Historical release | Release ID | Full versions |
| --- | ---: | --- |
| `arch-history-wezterm` | 447124589 | `20240203.110809.5046fc22.r965.ge1eae81a5-1` |
| `arch-history-wezterm-debug` | 447124632 | `20240203.110809.5046fc22.r965.ge1eae81a5-1` |
| `arch-history-noctalia-custom` | 445853513 | `5.5.0.custom.3bef83ac-2`, `5.6.0.custom.0a0dd757-2` |
| `arch-history-noctalia-greeter-t4t3z0r` | 445845734 | `1.7.0-1` |

Fresh inspection enumerates every historical release and its assets, including empty releases. Review the observed identities and counts against this baseline before approving a copy. The inspection hash authorizes the complete exact inventory, including any explicitly reviewed changes within the bounds below. Unknown historical tags, incomplete discovery, unsupported contents and mismatches with the dispatch hash stop the execution.

## Protected invocation for R04

Register `.github/workflows/migrate-package-history.yml`, job ID `migrate`, display name `Migrate signed package history`, using workflow dispatch from production `main`. Use the owner-reviewed `arch-repo-publish` environment and its deployment branch restriction. Use the shared `arch-repo-publish` concurrency group with cancellation disabled. Preserve queueing where supported. The approved checkout must be clean, with persisted credentials disabled. The protected job needs repository-token `actions: read` and `contents: write` for copy. Give the job only the verification key from the approved commit and the tools used to inspect and verify archives. Review the concurrency, environment approval and permission declarations at the exact infrastructure revision before activation.

Call `package_migration.run_migration(root=…, inputs=…, output=…, plan_output=…)`. Pass typed booleans and propagate the callable's exit code. Use runner-private result destinations outside the checkout. Set the protected job timeout to **120 minutes**, including setup. Run the callable in its own process under a **110-minute process deadline** with interruption by SIGINT followed by a hard kill after 30 seconds, for example with GNU `timeout --signal=INT --kill-after=30s 110m`. The process supervisor bounds socket stalls and runner interruption across the entire callable. Reserve the remainder of the job for evidence collection.

| Dispatch field | Read-only inspection | Copy |
| --- | --- | --- |
| `migrate` | Boolean `true` | Boolean `true` |
| `copy` | Boolean `false` | Boolean `true` |
| `writers_quiesced` | Boolean `false` | Boolean `true`, approved by the owner |
| `expected_revision` | Exact lowercase main commit OID | Exact lowercase main commit OID |
| `inventory_sha256` | Empty string | Exact 64-hex hash from verified inspection |

Admission checks repository name and ID, dispatch, exact workflow and job, checkout and remote main, active run and attempt, and typed inputs against the event. The inventory hash covers source tag-to-release bindings and the complete source and destination records, including asset names, IDs, states, sizes, digests, labels and public URL identities. It is SHA-256 over sorted-key compact JSON. The copy recomputes it before acquiring originals. The plan and result expose package and asset identities without labels, URL credentials, response bodies or subprocess diagnostics.

Before authorizing copy, the owner must resolve any pending legacy pruning or publication recovery under its existing authority, disable the 13 production package-publisher workflows and the legacy maintenance workflow, and drain every queued, waiting and running legacy execution. The owner attests that administrative, manual and other writers are also held through final verification. Preserve evidence of the disabled workflow IDs, drained runs, approved main and inspection hash with the protected approval. The callable verifies each registered legacy writer is `disabled_manually` and checks repository runs in the `queued`, `in_progress`, `waiting`, `pending` and `requested` states at preflight, per copy and at terminal verification. It also rechecks the exact active migration job. The environment and concurrency settings are deployment controls verified in R04. [GitHub workflow inventory](https://docs.github.com/en/rest/actions/workflows) · [GitHub run status filters](https://docs.github.com/en/rest/actions/workflow-runs?apiVersion=2022-11-28)

## Copy and result contract

- Migration is a pre-bootstrap operation. Main must remain the exact approved revision, and the authoritative matching-ref query for `heads/repo-metadata` must return a complete empty list. A matching branch, an ambiguous response, or a changed main stops execution. The legacy DB and file list are checked with the configured R02 signing primary and subkey. Their signed entries bind every currently referenced package and signature to the destination inventory. The four metadata assets and both other support assets occupy capacity and remain protected. [Git reference matching](https://docs.github.com/en/rest/git/refs?apiVersion=2022-11-28)
- Each source asset must have an exact uploaded record and canonical public URL for its release tag. Stage the original archive and detached signature in private files, stream and hash both, and verify the detached signature before extracting `.PKGINFO`. Require the configured architecture, registered package and family, full version including epoch, and canonical filename. Require all mandatory members of each exact family version across releases, including WezTerm and WezTerm Debug. Optional historical members may be absent.
- The plan binds the authenticated pairs, exact source identities, corresponding destination identities and capacity before mutation. All destination assets, including starters and support assets, count toward 300. An exact existing destination asset must also deliver the original public bytes. Either side of a partial pair can be completed. A starter, missing digest, bytes mismatch or contradictory record blocks the filename.
- Before the first upload, recheck the complete source and destination inventories, public legacy metadata and transition. Before every upload, reread the relevant source release and full asset page, the full expected destination inventory, active job, writer quiescence, main and pre-bootstrap ref state. Upload the planned original through a locally rehashed file descriptor. Verify the response's new ID, name, state, size and digest and independently verify public delivery. Expected inventory advances only once those bytes verify. [GitHub release uploads and starter assets](https://docs.github.com/en/rest/releases/assets)
- On an ambiguous response, inspect actual destination inventory once and verify public bytes if the expected asset appears. Stop the batch even when it reconciles. An absent, conflicting, incomplete or publicly unverifiable asset leaves an exact unresolved identity. Successful copies and originals are preserved. A new dispatch requires fresh inspection and approval of the resulting inventories and resumes only with missing bytes. There is no persistent migration journal.
- Terminal verification rechecks public legacy bytes and every available historical copy, the exact original source inventories, the expected destination inventory and the transition. Successful copy requires all approved pairs to be present and publicly verified. The final result records confirmed copies and remaining candidate names linked to exact plan records. Only `verified_completion`, `already_migrated` and verified `inspection` exit zero. `partial_migration`, `blocked`, `uncertain`, `competing_state`, `admission_failed` and `precondition_failed` exit nonzero. A verified partial copy retains its exact ID in the result. The workflow summary should include the independent outcome, approval hash, source and destination identities, confirmed and unresolved assets and remaining work. If a job ends without a final result, treat the published plan and any attempted upload as unresolved until fresh inspection.

## Request and resource ceilings

Release discovery allows one complete 100-entry page and accepts fewer than 100 total release records, with at most 20 registered historical releases and one asset page per historical release. The destination uses one tag lookup plus one to three asset pages. Each writer or status collection uses one complete page with fewer than 100 records. The migration stages up to six pairs with at most twelve asset uploads.

| Authenticated REST path | Observed-shape copy | Ceiling |
| --- | ---: | ---: |
| Admission attempt, jobs, main and quota | 4 | 4 |
| Initial discovery, 20 source pages, destination, main and ref | 25 | 27 |
| Preflight, including writer and active run checks | 33 | 35 |
| Per copy, source tag and assets, destination, ten transition reads, POST | 15 | 17 |
| One ambiguous response reconciliation | 0 | 4 |
| Final verification, including writer and active run checks | 33 | 35 |
| Total | **245** with ten uploads | **309** with twelve uploads and a lost final reply |

The observed-shape inspection with no destination copies uses 54 REST calls. An already-migrated run with the same one-page destination uses 62. The longest unambiguous batch uses 305. Budgeting reserves up to 35 terminal reads and four reconciliation reads before any upload. The transport charges attempted requests, caps usable capacity at the assumed shared 1,000 REST requests per hour, and applies the reviewed F06 handling of missing, malformed, wrong-resource, expired or regressing quota observations, including the last terminal read. A successful upload response remains available as evidence if its quota headers stop further REST use. Transport losses without response headers consume a request from the last verified allocation. GraphQL consumption is **zero**. REST follows zero redirects, uses a 30-second socket inactivity timeout, and reads at most 4 MiB plus one overflow-detection byte per response, at most 1,296,040,245 such bytes over 309 attempts.

The observed-shape copy uses 42 public transfers, including ten source downloads, ten destination deliveries, ten final deliveries and twelve legacy metadata reads. It reads 230,206,341 original bytes plus three sets of legacy metadata. The longest path uses 48 transfers, 144 public requests and 96 followed redirects, with up to two approved delivery-host redirects per transfer. The 256 MiB source aggregate also bounds any individual original archive and the upload body aggregate. Each signature is capped at 16 KiB. Each legacy metadata archive is capped at 16 MiB. Public transfers read at most 906,067,968 allocated body bytes plus up to 48 overflow-detection bytes across source, destination, and three legacy reads. Public deadlines include redirects and are 180 seconds for each original archive and 15 seconds for each signature or legacy metadata asset.

Package bodies stream with 1 MiB chunks. Staged payload disk usage peaks at 256 MiB of originals or one legacy metadata set of at most 32 MiB plus 32 KiB, with a private public-only keyring and bounded transfer buffers. The committed key input is capped at 64 KiB before import. Up to five Git calls have 30-second limits. Up to nine GnuPG calls have 60-second limits. Up to six native package metadata extractions and two legacy zstd decompressions have 30-second limits. Package metadata stdout is capped at 1 MiB and each decompressed legacy archive at 64 MiB. The job and process deadlines govern the combined path.

## Later transition and rollback

1. Qualify R04's protected deployment and actual service behavior on disposable resources. In the separately authorized transition, quiesce the legacy writers, inspect the exact inventory, approve and complete the copy, and independently reconcile the result before proceeding.
2. Under separate owner authorization, bootstrap `repo-metadata` from the verified signed legacy state, then verify raw metadata delivery and package references before switching clients. Keep all six support assets in `arch-repo` and keep the original historical releases and assets during the compatibility period.
3. Verify clients are using the new signed metadata and succeeding through normal package updates before separately authorizing any support or historical cleanup. Protect every still-required signed rollback snapshot and its referenced package pairs.
4. Repository-level restoration uses the R02 protected metadata recovery operation. The chosen source must be a signed ancestor with every referenced package and signature still available. Individual family rollback installs the exact original compatible archive set explicitly with one `pacman -U` transaction under the existing trusted signature policy. Keep the original detached signatures alongside the files. Include all required split packages at the same exact version, including WezTerm Debug. Account for installed optional members, including dependencies, and use matching historical versions where available or arrange a deliberate removal if necessary. Confirm the explicit downgrade and account for later upgrades from current sync metadata. [pacman](https://man.archlinux.org/man/core/pacman/pacman.8.en) · [pacman signature policy](https://man.archlinux.org/man/core/pacman/pacman.conf.5.en)

GitHub list pages, refs, workflow state and uploads are separate observations. Shared serialization covers participating writers. An independent writer can race the final check and upload, public delivery may lag, quota may fall, and runner termination can leave an uncertain asset. The isolated service qualification still needs to verify request and header behavior, GitHub's release and run pagination, protected job integration, public delivery and lost-response reconciliation. R03-D registers its fixture tests in the existing Arch qualification workflow. Consolidated Arch CI and service qualification remain pending.

## Implementation review evidence

The starting and final checkout were `/home/t4t3z0r/repos/packages` on `surfaceh4xb0xhome`, branch `feature/redesign-r03`, HEAD `eecfd55f1676f2702dd2450ce42de0ac20bfedc1` and committed tree `85bde5b8aa8392c0f80c069937c7f9e5023dc9ca`. The index file's SHA-256 was `0928cf49611c45ef0a747c575dff85547ea79f4cb8bf128c21a4a877319be823` at both checks. The supplied strict SHA-256 manifest verified all 19 starting changes, ten modified and nine untracked. The final worktree has 25 changes, 11 modified and 14 untracked. R03-D touched four tracked files and added five. The other 16 starting files verified byte-for-byte against the admission manifest.

| Requirement | Disposition |
| --- | --- |
| D-R01–D-R02 | Compared the production archive, R02 publisher and C2 maintainer. Added bounded complete discovery, inventory approval, pre-bootstrap admission, active workflow binding and writer checks. Production enablement belongs to R04. |
| D-R03–D-R04 | Implemented streamed authentication, full version and split-family checks, a fixed copy plan, exact collision handling and legacy protection. |
| D-R05–D-R06 | Implemented copy-only execution, bounded ambiguity reconciliation, independent final verification and fresh restart using actual inventories. |
| D-R07 | Exercised the 309-REST, 144-public-request ceiling with twelve uploads, three destination pages and a lost final reply. The operation uses no GraphQL. |
| D-R08 | Documented the R04 transition, legacy compatibility and existing rollback paths. |
| D-R09–D-R10 | Registered tests in the existing Arch workflow, ran the focused local suites and verified the unstaged checkout identities. |

The local run passed **184 of 190 tests** across seven suites with six Arch-tool skips. The migration suite passed all 22 tests, including two using ephemeral signing keys and the installed GnuPG, bsdtar and zstd. The six skips require native Arch `vercmp` or `repo-add`. No Arch tooling was installed. The Arch workflow and actual-service tests remain pending. R03-D ended before consolidated R03-E review or qualification.

This implementation involved zero remote mutations, staging, commits, pushes, PRs, CI dispatches, metadata bootstrap, release changes, production environment changes or production private signing-secret access.
