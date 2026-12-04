# Architecture decision records

ADRs capture implementation choices that refine, but do not silently override, locked product decisions. Accepted ADRs are immutable; superseding decisions create a new ADR that links to the old record.

Statuses: `Proposed`, `Accepted`, `Superseded`, `Rejected`.

| ADR | Status | Decision |
| --- | --- | --- |
| [0001](0001-canonical-contract-authority.md) | Accepted | Canonical contract authority |
| [0002](0002-initial-release-profile.md) | Accepted | Initial delivery profile and stage gates |
| [0003](0003-effective-security-posture.md) | Accepted | Effective execution security posture |
| [0004](0004-full-width-windows-file-identity.md) | Accepted | Isolate full-width Windows file identity |
| [0005](0005-initial-candidate-artifact-identities.md) | Accepted | Bind initial candidate rules to observed artifact identities |
| [0006](0006-fail-closed-compatibility-analysis-contract.md) | Accepted | Make compatibility analysis exact-target and fail closed |
| [0007](0007-authority-nonexpanding-transform-rebinding-contracts.md) | Accepted | Make generated transform rebindings authority-nonexpanding |
| [0008](0008-non-authorizing-transform-artifact-verification.md) | Accepted | Verify transform artifacts without granting authority |
| [0009](0009-non-authorizing-static-import-rewrite-planning.md) | Accepted | Plan exact static module-specifier rewrites without execution authority |
| [0010](0010-deterministic-in-memory-transformed-source-emission.md) | Accepted | Emit transformed source deterministically in memory |
| [0011](0011-canonical-bounded-static-match-evidence.md) | Accepted | Emit canonical bounded static-match evidence |
| [0012](0012-bounded-deterministic-source-map-v3-emission.md) | Accepted | Emit bounded deterministic Source Map v3 artifacts |
| [0013](0013-complete-deterministic-transform-artifact-bundles.md) | Accepted | Assemble complete deterministic transform artifact bundles |
| [0014](0014-content-addressed-materialization-manifest.md) | Accepted | Plan content-addressed materialization without filesystem effects |
| [0015](0015-windows-managed-content-addressed-publication.md) | Accepted | Windows managed content-addressed publication and leasing |
| [0016](0016-bounded-windows-job-object-ownership.md) | Accepted | Bounded kill-on-close Windows Job Object ownership |
| [0017](0017-atomic-windows-job-owned-process-launch.md) | Accepted | Atomic Windows Job-owned process launch |
| [0018](0018-bounded-package-tree-manifest-contract.md) | Accepted | Bound the canonical package-tree manifest contract |
| [0019](0019-bounded-windows-package-tree-observation.md) | Accepted | Retain bounded Windows package-tree observations |
| [0020](0020-content-addressed-windows-package-snapshots.md) | Accepted | Content-addressed Windows package snapshots |
| [0021](0021-authority-nonexpanding-execution-artifact-rebinding.md) | Accepted | Separate static execution authority from generated build-bound artifact evidence |
| [0022](0022-identity-bound-retained-executable-capabilities.md) | Accepted | Identity-bound retained executable capabilities |
| [0023](0023-bounded-execution-target-and-resolution-contracts.md) | Superseded by [0026](0026-execution-contract-v2-and-pre-authorized-launch-plans.md) | Bounded execution target and resolution contracts |
| [0024](0024-revocation-current-local-live-execution-authorization.md) | Accepted | Revocation-current local live execution authorization |
| [0025](0025-atomic-authorization-consumption-and-job-owned-launch.md) | Accepted | Atomic authorization consumption and Job-owned launch |
| [0026](0026-execution-contract-v2-and-pre-authorized-launch-plans.md) | Accepted | Execution-contract v2 and pre-authorized Windows launch plans |
| [0027](0027-bounded-blocking-execution-supervision.md) | Accepted | Bounded blocking execution supervision |
| [0028](0028-bounded-non-authorizing-certification-evidence.md) | Accepted | Bounded non-authorizing certification evidence |
| [0029](0029-canonical-certification-profiles.md) | Accepted | Canonical certification profiles |
| [0030](0030-bounded-certification-artifact-verification.md) | Accepted | Bounded certification artifact verification |
| [0031](0031-generation-aware-local-certification-policy.md) | Accepted | Generation-aware local certification policy resolution |
| [0032](0032-atomic-local-certification-publication.md) | Accepted | Atomic generation-current local certification publication |
| [0033](0033-bounded-canonical-certification-runner-identity.md) | Accepted | Bounded canonical certification-runner identity |
| [0034](0034-generation-aware-local-certification-runner-policy.md) | Accepted | Generation-aware local certification-runner policy |
| [0035](0035-canonical-bounded-portable-package-scans.md) | Accepted | Canonical bounded portable package scans |
| [0036](0036-discord-disposable-smoke-certification-slice.md) | Accepted | Discord disposable-smoke certification slice |
| [0037](0037-freshness-bound-local-certification-control-plane.md) | Accepted | Freshness-bound local certification control plane |
| [0038](0038-verified-disposable-certification-scenario-runner.md) | Accepted | Verified disposable certification-scenario runner |
| [0039](0039-authenticated-g1-runtime-control-protocol.md) | Accepted | Authenticated G1 runtime control protocol |
| [0040](0040-immutable-g1-webview2-renderer-fixture.md) | Accepted | Immutable G1 WebView2 renderer fixture |
| [0041](0041-bounded-g2-openai-target-feasibility-evidence.md) | Accepted | Bounded G2 OpenAI target-feasibility evidence |
| [0042](0042-bounded-transparent-app-server-proxy-core.md) | Accepted | Bounded transparent app-server proxy core |
| [0043](0043-bounded-portable-app-server-process-session.md) | Accepted | Bounded portable app-server process session |
| [0044](0044-bounded-redacted-app-server-controls-and-ownership.md) | Accepted | Bounded redacted app-server controls and ownership labels |
