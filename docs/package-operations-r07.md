# Production package operations — R07

This document records the activated production architecture.
The historical design and qualification documents remain
applicable to their original checkpoints.

## Production architecture

- Source: main.
- Authoritative signed metadata: repo-metadata, x86_64/.
- Package and signature distribution: arch-repo release.
- Protected publishing environment: arch-repo-publish.
- Owner approval, main-only deployment eligibility and
  serialized protected operations remain mandatory.
- Thirteen registered package families use replacement publishers.
- Legacy release writers are retired.
- History migration remains manually disabled.

Verified operational baseline:
ed8be97c019c3ec52cbacb25fb9ce96758047694

Verified metadata generation:
3af65610de0adda8a0491140e9e3b06d0e32b668

These revisions identify evidence checkpoints, not permanent
expected heads. Review current authoritative state before operating.

## Normal release lifecycle

1. Observe daily upstream discovery, scheduled for 10:17 UTC.
2. Review exact candidate identity, source and package.
3. Record the owner's candidate decision.
4. Review the generated source-selection PR before merging.
5. Verify unsigned validation at the intended revision.
6. Separately authorize publication using a fresh same-run
   candidate and the protected environment.
7. Verify signed metadata, referenced assets and public delivery.
8. Verify reconciliation and the retained publication receipt.

Approval, unsigned validation and publication are distinct.
Do not infer permission for one operation from another.

Follow the detailed admission and recovery procedures in
[Protected package operations](package-operations-r04-c.md).

## Validation identity

Workflow input changes may change package fingerprints even
when recipes and selected sources are unchanged.

The R07 dependency integration changed all thirteen fingerprints.
The controller evaluated all thirteen as needs_validation,
without dispatching package builds or authorizing publication.

Historical receipts remain valid evidence of historical outcomes.
They cannot qualify a different input fingerprint.

## Dependency qualification

- actions/checkout: 7.0.1.
- actions/upload-artifact: 7.0.2.
- actions/download-artifact: 8.0.2.
- Native qualification: 985 tests across 58 suites,
  run 51690287292.
- Artifact interoperability: run 51692090918.
- Production controller verification: run 51692834848.

Dependabot PRs 60 and 61 were superseded by the combined
qualified integration and automatically closed without merge.
Temporary dependency qualification branches are retired.

## Maintenance, recovery and rollback

Use only the existing protected operation contracts.

Inspect exact state before requesting maintenance deletion.
Successful inspection does not authorize asset deletion.
Positive live eligible retention deletion remains unexercised.

For interrupted publication, establish the exact run and attempt,
signed metadata state, asset identity and ownership evidence.
Do not blindly retry or infer rollback authority.

Deliberate rollback requires separate authorization and verified
signed source generations with their required assets.

Notification failure does not negate verified publication.
Historical evidence must survive rollback and subsequent updates.

## Client operations

The accepted Arch client configuration is:

```ini
[t4t3z0r]
SigLevel = Required TrustedOnly
CacheServer = https://github.com/T4T3Z0R/packages/releases/download/arch-repo
Server = https://raw.githubusercontent.com/T4T3Z0R/packages/repo-metadata/$arch
```

Keep the repository verification key trusted through the approved
key installation procedure. Do not weaken signature requirements.

The Surface client transition was verified in R07-F4, followed by
the normal system upgrade and successful reboot in R07-G2.
These results do not establish complete physical hardware,
alternate-boot or rollback qualification.

The deferred Envy client and applicable Ansible definitions must
be transitioned before the next applicable custom repository
upgrade on that client. Verify the actual metadata endpoint,
signatures, package downloads and normal upgrade behavior.

Retain legacy compatibility material until the separately
authorized compatibility closure and retirement gate.

## Retained branches

- main: production source.
- repo-metadata: authoritative signed distribution metadata.
- qualification/r06-noctalia-physical: retained physical
  qualification work, not an approved production source.

Do not retire the physical qualification branch until its
separate qualification and disposition requirements are resolved.

## Remaining qualification limitations

The following owner-authorized deferrals are explicit outstanding
obligations, not claims of completed work.

---

# R07-H40 — Bounded compatibility retirement deferral

Status: OWNER_AUTHORIZED_DEFERRAL
Canonical checklist item: 14
Physical retirement completed: false

Production baseline:
ed8be97c019c3ec52cbacb25fb9ce96758047694

Authoritative metadata:
3af65610de0adda8a0491140e9e3b06d0e32b668

## Retain

- Authoritative signed metadata and unified package pool.
- All six legacy release support assets.
- All five remaining original historical package/signature pairs.
- Historical releases and tags pending compatibility closure.
- Migration workflow 465562113 in disabled_manually state.
- Migration-specific implementation, tests and documentation.
- Shared recovery, maintenance and publication infrastructure.

## Deferred obligations

- Transition envyfl1pb00k during the Ansible overhaul.
- Update applicable deployment repository definitions.
- Complete the client transition before the next applicable
  custom repository upgrade on the deferred client.
- Verify all applicable client endpoints, signed metadata,
  package downloads and normal upgrade behavior.
- Verify rollback generations and required asset availability.
- Inventory migration-only and shared dependency closure.
- Obtain separate compatibility closure and retirement authority.
- Qualify and verify the resulting production revision.

## Boundaries

This deferral does not establish completed client migration,
completed compatibility closure or completed physical retirement.
It does not authorize migration dispatch, asset deletion, tag
deletion, credential revocation or recovery-path removal.

The deferred obligations must be included in the final operational
documentation and post-remediation reminder reconciliation.

R07 backup consolidation, independent recovery verification and
permanent disposal of redundant material remain mandatory.

No production mutation authorized or performed by H40.

---

# R07-H41 — Bounded reconciliation qualification deferral

Status: OWNER_AUTHORIZED_DEFERRAL
Canonical checklist item: 13
Positive scheduled closure qualified: false

## Accepted evidence

- G3A: real manual upstream discovery.
- G3G/G3GR1: protected Broot publication and subsequent
  reconciliation, preserving the original incomplete evidence.
- Publication run 51411027679.
- Manual reconciliation run 51417533901 closed issue 52.
- H3: natural scheduled reconciliation run 51477608850,
  verified successful no-op.
- H29-H31: natural scheduled discovery run 51632446731,
  automatic candidate creation and notification verified.

## Outstanding qualification

Observe positive automatic scheduled reconciliation after a
naturally eligible, separately authorized package publication.

Verify:
- Exact published candidate, workflow run and attempt identity.
- Correct automatic issue closure and publication receipt.
- Preservation of historical publication evidence.
- No unrelated issue, asset, metadata or publication mutation.

Recent scheduled run metadata alone does not establish
successful positive closure.

Do not manufacture a publication to exercise reconciliation.
Do not delay necessary recovery solely to obtain this evidence.

Carry this obligation into operational documentation and
post-remediation reminder reconciliation.

No additional production mutation, package approval,
publication or workflow dispatch authorized by H41.
