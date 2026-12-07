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
