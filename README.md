# T4T3Z0R Packages

Package build and repository infrastructure for T4T3Z0R-maintained software.

## Repositories

- `arch/` — signed Arch Linux Pacman repository (`t4t3z0r`)

## Protected Arch publication

Each ordinary publisher checks fresh authorization inside the
`arch-repo-publish` environment and publication concurrency group. The first
check runs before the signing step receives its secrets. The shared publisher
repeats the check against the staged package bytes before archival or live
release mutation. It verifies current main, owner acceptance, environment
policy and owner review, plus the exact workflow, run, producer and artifacts.
Manual and controller dispatches use the same checks.

Dispatch a new run for each fresh ordinary publication. GitHub's deployment
review history is keyed by run ID, so the gate requires execution attempt 1
and producer attempt 1. Partial live transaction recovery belongs to W03's
separate durable recovery mechanism.

An owner-merged source-selection PR authorizes the exact applicable inputs at
the merge while the issue still has the same owner approval event. A later
owner reapproval requires a new explicit acceptance even if the inputs match.
For a renewed approval, initial publication, legacy migration or recipe
rebuild, the owner can merge a PR changing only
`.github/release-acceptance/<family>.json`. Generate the binding from a complete
checkout of the intended revision using existing read access to GitHub.

```sh
python3 -I -B scripts/package-pipeline/authorize-protected-release.py describe <family>
```

Review the generated schema-2 JSON before merging. `candidate_issue` and
`approval_event` are the exact positive GitHub issue number and current owner
approval event ID, or both `null` when there is no matching issue. The explicit
PR must be merged after the issue approval event. The gate refuses denied,
revoked, missing linked, or inconsistent candidate evidence. Remove or replace
the record on main to revoke or supersede its explicit authority.

The existing schema-2 build fingerprint covers family manifest, recipe,
publisher workflow and shared pipeline. The authorization also binds the
effective retention for the family's outputs and the repository verification
key. Changes outside these inputs can preserve eligibility. Main, issues and
environment policy can still change between a check and an operation. Historical
pruning recovery uses the same GitHub environment and serialization group.
The platform admits the recovery job under that environment's rules, and the
durable journal authorizes the exact pending pruning operation. The read-only
probe can check the shared configuration and review responses. End-to-end
recovery admission and serialization still require controlled CI qualification.

### Read-only GitHub API qualification

Use the `api_probe` input on the existing package pipeline workflow once a
reviewed revision is available on a qualification ref. A nonempty input selects
the probe job and skips the Arch validation job.

```sh
gh workflow run test-package-pipeline.yml --repo T4T3Z0R/packages \
  --ref <qualification-ref> -f expected_revision=<commit-sha> \
  -f 'api_probe={"package":"broot","run":<run-id>,"artifact":<artifact-id>,"review_run":<approved-run-id>}'
```

Use an existing first-attempt publisher run with a successful producer and a
still-retained direct transport artifact. `review_run` can identify a separate
already-reviewed run, or be `null` to read reviews from the sample run. An empty
review response confirms a readable endpoint but leaves approval payload
qualification incomplete. The probe also reads the retained WezTerm issue 20
and its selection PR 24. A changed or absent sample is reported as evidence
failure. The probe uses the job's GitHub token with Actions, Contents, Issues,
and Pull requests read access. It does not enter a protected environment or
run signing, publication, or package builds.

An HTTP success can still lack required evidence. In particular, qualification
must observe the environment's `can_admins_bypass` field, the branch policy's
`type`, direct artifact digest and run attribution, and a nonempty protected
review response. Record endpoint failures and missing fields before deciding
whether the same token can obtain equivalent evidence.

### Ordinary version eligibility

The shared pre-signing gate downloads the live rolling release by exact asset
ID. It verifies the release digests, package and database signatures, and both
database inventories using the restricted validator. It compares complete
package metadata versions with Arch `vercmp`. Every existing output in a family
must advance, including optional companions already present. First publication
requires proven absence and explicit owner acceptance. Rebuilding identical
bytes at an equal native version is ineligible.

Assembly reuses the verified predecessor package pairs. The publisher checks
current authority, version eligibility, candidate bytes and the exact
predecessor before archival and again immediately before the first live
upload. A refusal at the second check can leave the archived copies in history.
Serialization covers cooperating jobs.
Other GitHub writers can still change state between API calls. Durable exact
resumption and separately authorized rollback require W03.

A present explicit acceptance record must be valid for the current inputs,
candidate issue and approval generation. Removing it ends that explicit
authority. A fresh run can still use independently valid historical authority
for a replacement. Verified first publication always requires explicit
acceptance, and an in-flight run remains bound to its original authority.
Historical pruning keeps the version grammar used by its existing durable
journals and uses the same native comparator as ordinary publication.

For W02-C CI qualification, use the existing `test-package-pipeline.yml`
workflow at the exact reviewed qualification commit. An ordinary dispatch
with `expected_revision` runs the native regressions. A separate dispatch with
`expected_revision` and `production_inventory=true` runs only the read-only
production inventory job. Leave `api_probe` empty in inventory mode. The job
checks the sealed predecessor from the W02-C inventory, prints the verified
full versions, and reports the native Noctalia comparison. The sealed metadata
matches the production checksum manifest convention and the pinned public key.
CI still needs to confirm binary asset access with the read token, the exact
signer for every pair, and compatibility of the signed database records and
archive inventories with the restricted W01 verifier. Follow
`DECISION-github-actions-execution-standard.md` for each authorized launch,
including a single dispatch, bounded run discovery and API availability
retries, exact identity verification, an automatic noninteractive watcher,
and persistent, checksum-sealed evidence.
