# Competitive gap assessment

The maintainer's preliminary review identifies three overlapping workflows. The descriptions below reflect project documentation. The review produced collection priorities and hypotheses for later comparison. Comparative performance, detection accuracy, false positives and product uniqueness remain unmeasured.

| Workflow | Documented overlap | Question for formal comparison |
|---|---|---|
| Collect and process incident artifacts | Velociraptor packages queries as artifacts. UAC uses collection profiles on Unix-like systems. LinuxCatScale supplies Linux collection, processing and reporting scripts. [Velociraptor artifacts](https://docs.velociraptor.app/docs/artifacts/) · [UAC documentation](https://tclahr.github.io/uac-docs/) · [LinuxCatScale](https://github.com/WithSecureLabs/LinuxCatScale) | With two accessible sources and one denied source, can an investigator identify which conclusions the available observations support? |
| Query operating-system state | osquery exposes operating-system information through SQL tables. [osquery](https://github.com/osquery/osquery) | Can the investigator distinguish PID reuse and identical socket identifiers observed in different namespaces? |
| Audit configuration and inspect indicators | Lynis documents security auditing and hardening checks. Rootkit Hunter and chkrootkit provide local checks for suspicious conditions. [Lynis](https://cisofy.com/lynis/) · [Rootkit Hunter](https://rkhunter.sourceforge.net/) · [chkrootkit](https://www.chkrootkit.org/) | Can an investigator trace a reported indicator to the original input, examine contrary observations and repeat the assessment offline? |

TraceQuarry, Tracehound, Linux DFIR Toolkit, AIFT, LinuxPersist, Artifact Engine and Heimdall DFIR are candidates supplied by the maintainer. Their project identities, applicable versions, licenses and equivalent workflows still require verification.

## Differentiation hypotheses

1. Recording denied, partial and unattempted scopes can explain rule eligibility even when a capture yields zero findings.
2. Binding process and socket identities to boot, namespace and observation interval can reduce incorrect cross-domain joins.
3. Preserving contradictory observations and their provenance can help an investigator resolve disagreements.
4. Linking each claim to exact byte extents can reduce the work required to check a finding.
5. Guidance that cites supporting evidence and missing inputs can help a human choose the next investigation step.
6. A versioned, offline deterministic path can make findings reproducible from the same captured bytes.
7. An optional interpreter restricted to approved findings and citations can explain results while preserving the evidence and detection boundary.

These are approved engineering targets. M17 should compare named versions on equivalent scenarios, access levels and images. Measure eligibility and visibility gaps, seeded detections, false alerts with denominators, time to trace a finding, analyst effort, setup and resource use. This stage conducted no benchmark.

M09-A establishes the evidence transport. M09-B prioritizes host, process, socket and namespace context. M09-C covers accounts, privilege configuration, cron, systemd services and timers, selected SSH authorization metadata and authentication evidence. File and package integrity, kernel and environment observations, integrations with mature tools and external evidence interoperability remain later work. Tool output enters the evidence chain as a source observation with provenance.
