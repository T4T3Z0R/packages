# R02 publisher design and qualification

## Admission and signed preparation

The release registry binds all 13 package families to their production workflow, exact unsigned validation job, recipe style, family membership and output architecture. Admission checks repository `T4T3Z0R/packages` and ID `1345506543`, the manual dispatch with typed `publish: true`, the clean exact infrastructure checkout on approved `main`, and the active run and attempt. It shares the validation ledger's source-selection and upload-step checks. The same-attempt artifact name, ID, run origin, expiry, size and SHA-256 bind the exact ZIP to that validation. The validated source is the manifest selection at the approved commit.

Preparation snapshots the ZIP outside the checkout and extracts only admitted packages. It checks family membership, evidence checksums, actual `.PKGINFO`, native version ordering, architecture and canonical filenames. The DB uses the complete version including any epoch, while package filenames omit the epoch. Fixed recipes use the existing source-contract validator. GameShell uses the same-run detection outputs. Noctalia custom uses the verified rendering and admitted commit. Noctalia Greeter uses the admitted source tag and the validation job's tag and ancestry evidence. The current ZIP and expanded byte limits are each 2 GiB with at most 16,000 members.

Authenticated ref, commit and tree records identify four regular predecessor metadata blobs. Public raw bytes fetched at that immutable commit must match the blob sizes and hashes. The approved infrastructure's public key verifies both detached signatures. The metadata parser checks the zstd DB and file-list archives and their exact membership before preparation reads the fixed release inventory. Every active package and signature pair must match its release asset size and GitHub SHA-256 digest. Historical assets count toward capacity and collisions. An active optional member remains required in the next family update.

Preparation signs the candidate packages and runs native `repo-add --include-sigs` incrementally against a scratch copy of the predecessor databases. It signs and verifies both successor archives. It independently compares exact candidate metadata and checks that unrelated descriptions and file lists remain byte-identical. The private context retains the exact predecessor for the lifetime of the publication. [repo-add manual](https://man.archlinux.org/man/repo-add.8)

## Operation and outcomes

`publication_orchestration.publish(api, public, **preparation)` runs the existing protected admission and native preparation in a private workspace. It polls the four public `repo-metadata` URLs against the exact, signed authoritative predecessor before signing. It rereads the ref after convergence, then checks the ref, public bytes, release inventory and approved main again before staging. Staging streams each package and signature from the verified file descriptor. Every pair needs exact release inventory identity and complete public size and SHA-256 verification. Active predecessor package and signature assets still require GitHub SHA-256 digests. The supplied production inventory observation for release `377187874` found SHA-256 digests on all 62 assets. Historical release qualification belongs to R03.

Each upload targets the fixed release and carries a random label unique to the attempt. The label lets inventory distinguish the attempted write from a concurrent same-name uploader when the response is lost. A direct receipt must identify a new asset ID, echo the name and label, and match the exact size, digest and canonical public download URL. Reconciliation requires the same fields in the bound release inventory and a complete public read before it can resume. A `starter` asset occupies a slot and cannot satisfy a required pair. A starter, collision or other uncertain asset is preserved. Each candidate filename receives at most one attempted upload. Successful assets retain their normal GitHub labels. [Release assets API](https://docs.github.com/en/rest/releases/assets#upload-a-release-asset)

The successor request carries `expectedHeadOid` and exactly four regular-file additions. It uses the signed bytes captured at preparation. Immediately before the mutation, the publisher checks the same release and staged records, the metadata ref, production main and remaining reserves. The authoritative ref, immutable commit, complete tree and a second ref read establish the result. A unique commit headline binds a lost reply to the attempt alongside the exact parent and unchanged tree outside the four files. The Git blob IDs and lengths must identify the exact signed bytes. An attributable revision with incorrect metadata can be restored once. A competing revision or a lost reply with the old ref still visible preserves staging. A late commit may still be in flight in the latter case. [GitHub conditional commit input](https://docs.github.com/en/graphql/reference/commits#createcommitonbranchinput) · [Git tree reads](https://docs.github.com/en/rest/git/trees#get-a-tree)

Automatic restoration rechecks the signed predecessor files against their retained bytes, verifies both detached signatures and checks that every retained package and signature is still in the same release with the expected size and digest. It conditionally commits those four exact files against the confirmed invalid head. The one restoration attempt uses the same read-only reconciliation as a successor. Cleanup runs only against a known authoritative, signed state. After restoration it also waits for public convergence. Cleanup reconciles at most twelve deletion attempts by exact asset ID with a final inventory and ref check. It checks the ref before each deletion, and preserves foreign, renamed, replaced and uncertain assets. No historical package is downloaded during these operations.

| Structured outcome | Interpretation |
| --- | --- |
| `preparation_failed` | Publisher setup, admission, candidate or predecessor verification, public predecessor convergence, or local successor preparation stopped publication. The reason identifies the stage. |
| `staging_failed_predecessor_preserved` | A staging precondition, upload, or public asset check failed and the predecessor ref was observed |
| `commit_rejected_predecessor_preserved` | A definite successor rejection left the predecessor authoritative |
| `published` | Exact immutable successor, verified staging, and matching public metadata |
| `committed_but_unconfirmed` | Exact immutable successor verified, with public delivery or final head confirmation pending |
| `predecessor_restored` | Exact predecessor bytes committed and publicly verified |
| `restoration_unconfirmed` or `restoration_failed` | Owner attention required |
| `unexpected_competing_state` or `unresolved` | Operator inspection required, with unresolved assets preserved |

## Workflow result and exit contract

- Call `publication_orchestration.run_publisher(output=…, root=…, package=…, inputs=…, selected_source=…, artifact_id=…, archive=…, sign=…)`. Pass a text output stream, the exact unextracted ZIP path and the existing detached-signing callback. Pass `gameshell` when required. The function writes one JSON line and returns **0 only for verified publication**, otherwise **1**.
- Call `publication_recovery.run_operator_recovery(output=…, root=…, inputs=…)` in the distinct recovery job. It writes the same result format with `operation=operator_restoration` and returns **0 only for verified restoration**, otherwise **1**. Its `publication_verified` is false for every outcome. A verified automatic restoration reports `restoration_verified=true` and the candidate publisher still returns 1.
- The result includes the runner run and attempt, package family, admitted source and artifact identities, package names and versions, release and confirmed asset IDs, expected and observed metadata heads, and successor and restoration revisions where known. Failure reasons use fixed codes. Request counters include sanitized status, request ID and quota observations. The report contains no tokens, subprocess diagnostics, request bodies, download URLs or credentials.
- R04 should publish the JSON as a step output and propagate the callable's return code as the step exit. Keep the existing `Sign and publish` job name and successful `Notify signing approval ready` dependency. The publisher step must have its actual conclusion, with normal failure propagation. The existing ledger and candidate reconciler continue to use the successful protected job as evidence, including historical jobs whose unsigned ZIP expired. They need no result artifact or new ledger entry.

### Summary and completion notification

| Summary field | Workflow interpretation |
| --- | --- |
| `operation`, `outcome`, `reason`, `publication_verified` | Publication verified, incomplete, or failed. For an operator dispatch, candidate publication is outside the operation. |
| `recovery`, `restoration_verified`, `predecessor`, `restored` | Exact restoration verified, failed, unconfirmed, or unnecessary. Report verified recovery even if a later cleanup stops. |
| `cleanup`, `cleanup_removed`, `cleanup_unverified` | Cleanup verified, failed, stopped, preserved, or unnecessary. Show confirmed and uncertain exact asset IDs. |
| `public_converged`, `public_head`, `observed_head` | The four public bytes matched, could not be confirmed, or were unchecked for the named revision. Show the authoritative observation separately. |
| `owner_attention` | Owner intervention required. This field does not gate notification. |

Write the same status fields to `GITHUB_STEP_SUMMARY` and use the result's `notification.title` and `notification.message` with the existing Pushover form POST, credentials and Actions run URL. Keep the signing-approval notification as its own step and dependency. Run completion notification and summary after success or failure, including a fallback with unavailable result and unknown final state if the publisher never emitted output. Automatic restoration sends one completion message covering the failed publication and verified recovery even when owner intervention is unnecessary. Give the Pushover POST a separate step outcome with `continue-on-error: true` and show that outcome in the summary. Its failure calls for notification troubleshooting without changing the verified publisher outcome, repeating a mutation, or restoring metadata. Cancellation or runner loss can prevent both the result and the post-run steps.

## Protected operator restoration

`publication_recovery.recover_publication(root=…, inputs=…)` takes typed `restore: true`, `expected_revision`, `expected_current_head`, and `restoration_source`. It verifies repository name and ID, dispatch inputs, exact clean `main` checkout, active run and attempt, and registered job. R04 must register `.github/workflows/recover-package-publication.yml` with job ID `restore` and display name `Restore signed package metadata`. GitHub supplies human authorization through the job's protected environment. Existing production release-approval policy checks elsewhere still apply. [GitHub environment protection](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

Recovery uses `GITHUB_TOKEN`, approved infrastructure's public key, immutable Git history, and the current release. One bounded comparison verifies that the chosen source is an ancestor of the expected current head. Both source signatures and all referenced release pairs must verify before the head and approved main are rechecked and the one conditional restoration is attempted. This path has its own budget and uses neither signing credentials nor Actions artifacts. The workflow definition and activation belong to R04. [Compare commits API](https://docs.github.com/en/rest/commits/commits#compare-two-commits)

## Authenticated request accounting

An attempted transmission consumes its local slot before the network call. The 100-attempt publisher ceiling includes the quota snapshot, unsuccessful transmissions, uploads, and deletes. `Limit`, `Remaining`, `Used`, `Reset`, and `Resource` are recorded per request. Admission and subsequent accounting conservatively use 1,000 REST requests and 1,000 GraphQL points per repository per hour. The two fixed GraphQL mutation attempts are charged against separate provisional 10-point allowances. The second slot is reserved for automatic restoration. Capacity checks use the last usable quota observation with local debits and fail closed at expiry. [REST limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#primary-rate-limit-for-github_token-in-github-actions) · [GraphQL limits](https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api)

| Normal execution REST path | Maximum attempts |
| --- | ---: |
| Admission run-attempt details, jobs page, artifact by ID, production main, quota snapshot | 5 |
| Preparation metadata ref, exact commit, recursive tree, ref after public convergence | 4 |
| Preparation inventory, fixed release lookup and up to three asset pages | 4 |
| Pre-staging head checks, approved main and one inventory | 7 |
| Package/signature uploads | 12 |
| Final staging inventory, metadata ref and approved main | 6 |
| Forward without ambiguities | **38** |
| Ambiguous upload reconciliation, at most one inventory per attempted upload | Up to 4 per ambiguity, charged within the 52-attempt forward ceiling |
| Successor authoritative ref, commit, recursive tree and ref recheck | 4 |
| Final authoritative ref after convergence of a verified successor | 1, on the success path |
| Automatic restoration inventory and expected head recheck | 5 |
| Restoration authoritative ref, commit, recursive tree and ref recheck | 4 |
| Final authoritative ref after restoration convergence | 1 |
| Cleanup initial and final ref, two inventories, and one ref per attempted deletion | 22 |
| Cleanup deletes by exact asset ID | 12 |
| Terminal reserve, successor inspection plus restoration and cleanup | **48** |
| Shared hard ceiling | **100 REST, 2 GraphQL mutations** |

The maximal terminal branch spends four REST calls on successor inspection, ten on restoration through final ref verification, and 34 on cleanup. A verified successor goes through its own final ref check. Each upload leaves room for one four-request reconciliation inventory plus the terminal reserve. A verified ambiguous upload resumes only if current quota and the local ceiling also cover remaining uploads and final checks. The forward total, including all such inventory reads, is capped at 52. The six-package failure test exercises **50 forward + 48 terminal = 98 REST attempts**, two mutations, twelve uploads and twelve exact-ID deletes. Authenticated HTTP applies a **30-second socket timeout** and a 4 MiB response ceiling. The socket timeout is not a complete HTTP wall-clock deadline. R04 must set an overall job timeout and preserve the fresh protected recovery path for an interrupted run.

The operator mode has a hard limit of **24 REST attempts and one GraphQL mutation**. Its longest path uses **21 REST attempts**. Four are admission calls for run, jobs, main and quota. Six cover the first current ref, ancestry comparison and two commit/tree pairs. The last **11** are reserved before reading the release inventory and cover that inventory (up to four), the pre-mutation ref and main rechecks, four commit-verification reads, and the final ref after convergence. Operator recovery performs zero release writes or asset verification downloads.

## Public limits

Public requests carry no authorization or cookies and use their own counters. Raw branch and immutable reads allow zero redirects. An asset starts at its canonical `github.com` release download URL and may follow up to two HTTPS redirects to `release-assets.githubusercontent.com` or `objects.githubusercontent.com`. Followed redirects and refused redirect responses are observable in the public redirect count. HTTP status errors, unavailable or interrupted transfers, and size or digest mismatches have distinct error kinds. [Release delivery documentation](https://docs.github.com/en/rest/releases/assets#get-a-release-asset)

| Public operation | Request and transfer bound |
| --- | --- |
| Immutable metadata | Four GETs, one per file |
| Pre-staging metadata | One fresh four-URL round, up to 60 seconds |
| Public convergence | Two windows per normal execution, each up to 600 seconds and 40 four-URL rounds |
| Asset delivery | 12 logical reads and up to 24 followed redirects, at most 36 GETs |
| Normal public total | **364 GET attempts**, at most **24 followed redirects** |
| Operator public total | **164 GET attempts**, zero followed redirects |

Public metadata reads have a 15-second wall deadline and each `.db` or `.files` is capped at 16 MiB, with signatures capped at 16 KiB. Package and signature delivery uses bounded streaming SHA-256 verification with up to 180 seconds per asset including redirects, a maximum single package size below 2 GiB and an expected total body allocation of 2 GiB plus six 16 KiB signatures. Reads allow one additional byte per successful HTTP 200 to detect overflow. These rules bound body bytes consumed by a normal publisher at 4,901,732,692 and an operator recovery at 1,377,075,364. Redirect and error bodies are closed without consuming them. The service socket timeout is capped at ten seconds. An outstanding call that reaches its wall deadline can finish in the background. It shares the same transfer deadline and no new public transmission starts while it remains outstanding.

Convergence uses a monotonic deadline. A round compares all four URLs during the same poll, starts about every 15 seconds when requests finish in time, and truncates each request to the remaining window. A verified immutable commit with stale delivery is preserved and cannot produce `publication_verified`. Staleness alone never triggers automatic restoration.

## Mandatory R04 workflow contract

- Use `arch-repo-publish` for both protected jobs with required owner approval, deployments limited to `main`, and administrator bypass disabled. Use shared serialized publication concurrency with group `arch-repo-publish` and `cancel-in-progress: false`. Protect the workflow definitions, add static workflow regression checks of job identity, permissions, environment and concurrency, and qualify actual deployments for owner approval, main-only policy and bypass refusal.
- Give the protected runner only `actions: read` and `contents: write` via `GITHUB_TOKEN`. Keep the production signing key and passphrase exclusive to publishing. Provision the private GnuPG home before calling the publisher and pass the existing `sign_detached` callback with the passphrase on stdin. Recovery uses the public key from the approved checkout.
- Use typed workflow inputs and trusted validation outputs for the selected source, same-run GameShell detection evidence and exact artifact ID. Download the exact raw ZIP outside the checkout without extracting it. Deliver Noctalia diagnostic package trees separately from the candidate and evidence ZIP.
- Measure workflow traffic outside the publisher transports. This includes source and infrastructure checkouts, Actions artifact upload and exact-ID download and any associated lookup, validation/controller inspection, runner and tooling setup, upstream source or tag checks, dispatch and candidate reconciliation, and one Pushover call for approval plus one for completion. Production publisher and assembly traffic remains on the legacy path until migration.

## Native CI and service qualification

1. After independent review and explicit authorization, commit and push the reviewed tree to `feature/redesign-r02`. The shared `Test shared package pipeline` workflow has a push branch allowlist that excludes this branch, path-filtered PRs, and a manual revision-bound trigger. Its single `validate` job uses `contents: read`, a stock Arch Linux container, and checkout credentials disabled. Use manual dispatch to avoid a trigger change or production workflow activation. Its definition is present on the default branch. [Shared CI definition](https://github.com/T4T3Z0R/packages/blob/main/.github/workflows/test-package-pipeline.yml) · [GitHub manual workflow runs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
2. Dispatch `gh workflow run test-package-pipeline.yml -R T4T3Z0R/packages --ref feature/redesign-r02 -f expected_revision=<reviewed-commit>`. Identify the run by its exact head SHA and event, verify the checked-out SHA and inspect the native job logs. The job checks Arch tooling and runs `test_publication_admission.py`, `test_publication_preparation.py`, and `test_publication_orchestration.py` alongside the existing ledger, reconciler and legacy safety tests. Require the native epoch/pkgrel comparison, real signed incremental zstd update, and admission-through-restoration test to execute. These use Python, Git, Bash, `bsdtar`, `zstd`, GnuPG and Arch's `pacman` tooling including `repo-add` and `vercmp`. Local GitHub transport fixtures do not consume service requests.
3. Reuse `T4T3Z0R/package-publication-probe` (repository ID `1495553820`) for disposable service tests after separate authorization. The current workflow is manual or a push to the probe's `main` and uses its repository-local `contents: write` token, a stock Arch container and a 35-minute job timeout. The reviewed probe at `6aa7b6d9593b9535e603e454c1ea15338b97883d` generates ephemeral signing material and uses run-and-attempt-qualified refs and release tags. Its existing tests exercise real conditional commits, stale heads, public delivery, signature failure, exact restoration and native pacman clients. [Probe workflow](https://github.com/T4T3Z0R/package-publication-probe/blob/6aa7b6d9593b9535e603e454c1ea15338b97883d/.github/workflows/probe.yml) · [Probe implementation](https://github.com/T4T3Z0R/package-publication-probe/blob/6aa7b6d9593b9535e603e454c1ea15338b97883d/probe.py)
4. Extend only that disposable qualification when service evidence for the replacement itself is required. Use the reviewed commit's publisher bytes and bind fixture identities inside the probe harness. Keep production admission pinned to its exact repository and workflows. The existing probe does not execute the replacement publisher, test exact Actions ZIP delivery, validate deployment policy, or qualify upload receipts and labels, ambiguous responses, exact-ID deletion, all budgets, or completion notification. Capture those separately with probe-owned artifacts, releases and refs before production activation. The registered workflow and protected deployment contract still need R04 qualification.

Production-main reads, release inventory and the metadata compare-and-swap are separate GitHub operations. Serialization covers participating jobs. Independent writers can still race inventory, upload and deletion observations. A lost response can leave a late commit in flight, and quota expiry or secondary rate limits can interrupt confirmation or automatic recovery. The exact-ID and per-deletion head checks remain in force. A missing predecessor requires separate bootstrap work. Fresh protected operator restoration remains the recovery path for a known bad or unresolved head.
