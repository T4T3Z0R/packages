# Package infrastructure removal and staged migration

The final candidate uses the thirteen protected publisher jobs and the shared publication action. The publisher verifies the approved unsigned ZIP, signs and delivers the package and detached signature pairs, and advances signed `repo-metadata` conditionally. Operator restoration, authenticated pool maintenance and pre-bootstrap history migration each have their own protected execution and result. The [transition sequence](package-operations-r04-c.md#r07-transition-proposal) controls production activation.

## Removed implementations

The accepted R03 tree is `a9e6a62c81cee2bc79e8743f0a7b4f761dc3a7c7`. Compared with production `154947b58380af8e309cafd454484d2e8988966f`, it adds the replacement callables while still carrying the legacy system. Corrected R04-C already routes each protected publisher through the replacement action. At that checkpoint only the legacy maintenance workflow could execute the old writer's recovery path. The final candidate removes the following files.

| Removed path | Production or test consumers |
| --- | --- |
| `.github/workflows/maintain-package-history.yml` | Dispatches legacy inspection and recovery. Its path remains required in the staged Actions registration inventory. |
| `scripts/package-pipeline/assemble-repository.sh` | All thirteen production protected jobs build the old release tree and displacement staging here. |
| `scripts/package-pipeline/publish-repository.sh` | All thirteen production protected jobs invoke the old rolling release writer. It invokes the archive gate and the history writer. |
| `scripts/package-pipeline/publication-archive-gate.py` | The rolling writer invokes it for displaced pairs. Its subprocess dispatch selects the history writer or the archive verifier according to retention policy. |
| `scripts/package-pipeline/archive-repository.py` | The archive gate and the history writer invoke the legacy signed-pair preflight. |
| `scripts/package-pipeline/publish-history.py` | The archive gate invokes it for copying displaced packages. The rolling writer invokes it for pruning. Legacy maintenance loads it by filename with `importlib` to inspect and recover pruning transactions. |
| `scripts/package-pipeline/plan-history-pruning.py` | The history writer invokes it when planning a prune and again when validating a journal's decision. |
| `scripts/package-pipeline/maintain-history.py` | The deleted workflow invokes it for inspection and recovery of legacy pruning journals. |
| `scripts/package-pipeline/plan-retention.py` | The legacy planner suite invokes it directly. It has no production workflow or writer invocation. |

The removal also retires the protected jobs' explicit `diffutils` install, which served the old release writer's two inventory comparisons. Native `repo-add`, `vercmp`, GnuPG, libarchive and zstd remain required. Test CI retains standalone `jq` for native execution of the Noctalia Greeter source-selection workflow regression and stops requiring `repo-remove` and GNU `diff`. The tooling preflight also checks `gpgconf`, `curl` and `runuser` for retained qualification paths. Build and selection dependencies stay in their own jobs, including the selection writer's `diffutils` and GameShell's read-only GitHub release lookup. [Arch pacman package and dependencies](https://archlinux.org/packages/core/x86_64/pacman/) · [Native repository tooling](https://man.archlinux.org/man/repo-add.8)

## Behavioral coverage

| Retired suite | Retained or adapted behavior |
| --- | --- |
| `test_assembly.py` | Candidate filename, identity and membership checks, unsigned input enforcement, and signature verification remain in `test_publication_preparation.py`. Shell staging directory and pre-signed candidate requirements belonged to the legacy assembler. |
| `test_integration.py` | The native signed split-family update and unrelated-entry preservation are exercised in `test_publication_preparation.py`. Missing companions in Ghostty, Syncthing and WezTerm are exercised with real package ZIPs. Missing committed verification key refusal and signed predecessor restoration are in `test_publication_orchestration.py`. Legacy archive staging, full release repacking, and ad hoc multi-family publish batches are retired contracts. |
| `test_publication.py` | Exact ZIP and live inventory checks remain in admission and preparation tests. `test_publication_orchestration.py` covers verified package delivery before metadata commit, conditional failures, ambiguous replies, owned-asset cleanup and restoration. Release metadata overwrite, displaced-pair pruning and the old upload order are retired contracts. |
| `test_publication_archive_gate.py` | Invalid input and failed delivery block the replacement commit in admission, preparation and orchestration tests. Exact source authentication and copy collision refusal are exercised in `test_package_migration.py`. The old staging archive gate is retired. |
| `test_history_maintenance.py`, `test_history_publication.py` | `test_package_migration.py` covers complete signed historical source discovery, verified original bytes, exact IDs, idempotent copy and interruption reconciliation. `test_pool_maintenance.py` covers inspection, admission, fixed exact-ID deletion, stale state and lost delete responses. Per-release archive writes and journal creation, parsing, replay and removal are retired contracts. |
| `test_retention.py` | `test_pool_retention.py` covers signed protection, family completeness, ambiguous versions, native version ordering, expiry and capacity. `test_pool_maintenance.py` applies the authenticated plan. Filename-only archive decisions and per-release pruning plans are retired. |

The registry test still checks family membership against the workflow and retention contracts. The migration tests verify that a copy refuses a staged registration inventory missing the retired maintenance path. Workflow parity compares the retained publisher identities and validations to the production Git revision and checks that no candidate workflow or local action references the retired paths.

## Production dependency inventory for the pre-bootstrap stage

Use the production Git objects at `154947b58380af8e309cafd454484d2e8988966f` to identify the legacy baseline. This local read-only inventory enumerates the exact paths, modes and blob IDs for all fourteen writer definitions, the shared pipeline tree, the committed configuration and verification key, and every manifest-selected recipe tree. The recipe trees include generated recipe templates, local files, patches and upstream verification keys.

```bash
production=154947b58380af8e309cafd454484d2e8988966f
git ls-tree -r "$production" -- \
  .github/workflows/publish-{broot,engrampa,gameshell,ghostty,keepassxc,moonlight-qt,mousepad,noctalia-custom,noctalia-greeter,syncthing,thunar,wezterm,yazi}.yml \
  .github/workflows/maintain-package-history.yml \
  scripts/package-pipeline \
  arch/packages/{manifest,retention}.json \
  arch/keys/t4t3z0r-package-signing.asc \
  arch/{broot,engrampa,gameshell,ghostty,keepassxc,moonlight-qt,mousepad,noctalia-custom,noctalia-greeter-t4t3z0r,syncthing,thunar,wezterm,yazi}
```

- Keep the seven writer scripts in the table and all fourteen workflow definitions for the staged legacy runtime. The inventory includes the test-only `plan-retention.py` because it lists the exact production shared tree. If production CI is used for baseline qualification, keep its legacy test and tooling dependencies in that qualification checkout.
- The writer definitions call `scripts/package-pipeline/verify_source_contract.py`, `verify_validation_source.py` and `validate_noctalia_namcap.py` under the same directory. Their local import closure includes `xfce_source.py`, `mate_source.py`, `discover_upstream.py`, `select_package_validation.py` and `package_release_contract.py`. Dynamic calls among the old writer scripts are listed above. The production definitions use external checkout, artifact upload and artifact download actions and have no local composite action dependency. The staged migration workflow adds its reviewed local action and runtime.
- The complete shared pipeline tree is a validation fingerprint input. Preserve the production tree objects for historical evidence. The staged tree includes reviewed migration additions, so its fingerprint must be computed from that exact staged revision. Qualify the overlapping `github_validation_history.py`, `package_fingerprint.py`, `package_release_contract.py` and `validation_ledger.py` paths against both sides. The replacement adds bounded attempt pagination, Git timeouts, package family definitions and shared validation evidence checks respectively. The thirteen publisher definition paths also differ from production and need their production definitions in the stage.
- The separate candidate lifecycle remains in `.github/workflows/create-package-candidate-review.yml`, `.github/workflows/review-package-candidate-approval.yml`, `.github/workflows/package-validation-controller.yml` and `.github/workflows/reconcile-package-candidates.yml`. The controller reaches `release_approval_policy.py` through `dispatch_unsigned_validation.py`; reconciliation calls `reconcile_candidate_publication.py` and `close_published_candidates.py`. They retain the exact workflow and job contracts, historical Git fingerprints, and validation ledger without executing a legacy writer. A changed pipeline tree requires new matching validation where the existing approval contract calls for it. Historical validation and publication evidence uses its original Git revision.
- The required old writer files are staged dependencies only. Resolve pending legacy recovery before disabling and draining the fourteen registrations. The migration still checks their exact registered paths, observed IDs and disabled states, and rejects unfinished legacy runs. Verify a completed copy before bootstrapping `repo-metadata`. Construction and hosted qualification of the staged revision belong to R06/R07.

## Residual references

The [R02 publisher](package-publisher-r02-d.md), [R03 retention](package-pool-retention-r03-c1.md), [R03 maintenance](package-pool-maintenance-r03-c2.md) and [R03 migration](package-history-migration-r03-d.md) documents describe their historical acceptance checkpoints. This inventory and the R07 procedure intentionally name legacy paths. Migration's registered-writer list and the production-comparison and negative regression assertions intentionally retain historical identities. Signed legacy metadata, the six release support assets, the archived original packages, and their exact verification and protection remain compatibility requirements. The final workflows contain no invocation of the retired code.
