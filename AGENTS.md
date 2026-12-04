# Repository contributor instructions

## Engineering and security requirements

These requirements apply to automated coding agents and human contributors.

### Architecture

- Inspect existing architecture and reusable infrastructure before changing code.
- Prefer one maintained implementation over repeated security-sensitive logic.
- Do not introduce new abstraction layers unless they reduce complexity or enforce a necessary boundary.
- Preserve package-specific behavior, privilege separation and publication authorization.
- Identify affected callers, tests, fingerprints and security boundaries before implementation.
- Obtain approval before materially expanding the assigned scope.

### Security and dependency controls

- Never silence a linter diagnostic merely to obtain a successful check.
- Do not introduce diagnostic suppressions, broad ignore patterns, warning baselines or dependency-policy exceptions without explicit approval.
- Existing narrowly scoped compatibility rules must not be broadened.
- Do not disable, bypass, weaken or remove security checks to make tests pass.
- Keep external actions and container images pinned to reviewed immutable identities.
- Do not introduce unreviewed executable downloads or additional credential authority.
- Preserve read-only credentials wherever write authority is unnecessary.
- Keep publication, signing and protected environment authorization explicit.
- Treat upstream source, build output and downloaded artifacts as untrusted data.
- Do not move privileged code into a location writable by an unprivileged build account.

### Implementation and regression testing

- Prefer small, reviewable changes with clearly stated invariants.
- Preserve behavior when refactoring unless the approved task specifically changes it.
- Update tests to verify the resulting behavior, not merely the presence of filenames or strings.
- Exercise meaningful negative controls for changed security boundaries.
- Never claim that a mocked test proves native execution behavior.
- Test actual execution with the production-equivalent toolchain where practical.
- Check all necessary executables and test dependencies before qualification.
- Inspect adjacent failures before repeating an expensive build.
- Do not run root-requiring native tests on a persistent host.

### Qualification evidence

- Report the exact revision and Git tree being tested.
- Report exact commands, tool versions, exit statuses, test counts and skips.
- Distinguish tests actually executed from tests proposed or inferred to pass.
- Do not describe a partially completed or skipped qualification as successful.
- Do not conceal unrelated failures.
- Qualify committed source without undocumented untracked dependencies.
- Test the final source tree after all implementation changes.
- A successful implementation report is not independent acceptance evidence.

### Repository operations

- Do not commit, push, merge, dispatch workflows, publish releases, sign packages, change secrets, alter protected environments or change repository settings unless explicitly authorized.
- Preserve unrelated worktree changes and sealed qualification records.
- Do not enable intentionally disabled workflows.
- Stop at explicit project acceptance gates.
- Do not treat these instructions as authorization to perform additional operations.

### Completion reports

Every substantial implementation report must include:

1. Starting and ending repository identities.
2. Files changed and the reason for each change.
3. Security boundaries affected and how they were preserved.
4. Tests actually executed and their results.
5. Remaining limitations, failures, skips and unverified assumptions.
6. Any decisions that deviated from the approved implementation plan.

Independent review is required before acceptance of security-sensitive changes.
