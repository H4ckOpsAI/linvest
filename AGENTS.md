# Working on Linvest

Start each session with [project status](PROJECT_STATUS.md). Confirm the checked-out revision, working tree, current objective, acceptance criteria, and scope authorized for this session. A roadmap entry schedules work. Authority to change the repository comes from the maintainer's task.

## Engineering workflow

1. Consult the [master blueprint](docs/MASTER_BLUEPRINT.md) for decisions and the specification it references for the interface being changed. The numbered Day 1–4 documents and journals explain the original rationale. Preserve them as history.
2. Identify the contract, consumers, existing data versions and failure paths affected by the change. Surface any conflict with an accepted decision. Record a proposed amendment with its rationale, affected contracts, compatibility impact and maintainer disposition in the blueprint before relying on it.
3. Keep the change within one reviewable objective. Exercise it through its normal public entry point as soon as that entry point exists. Keep dependencies minimal, bounded, and usable offline. Treat schema changes as changes to a public interface.
4. Validate against the milestone criteria. Use synthetic fixtures in the repository, CI, examples and issue reproductions. For every new collector, parser or rule, include a positive case, an empty or negative case, and a case with restricted, incomplete or malformed input. Exercise replay and evidence-reference resolution whenever derived output changes.
5. For evidence I/O or supervision changes, test the affected limits, interruptions, retries, resource cleanup and hostile inputs, including failures during publication. Run security and distribution checks in controlled test environments. Report only configurations actually tested.
6. Before handoff, inspect the full working-tree diff including new files. Record the objective reached, verification commands or evidence, limitations, open decisions and next action in project status. Distinguish specification, implementation and qualification. Keep a single current roadmap there.

## Security and evidentiary responsibilities

- Preserve original captured bytes, provenance and coverage through every stage. Keep derived output separately versioned and reproducible. Link each finding to verifiable source observations, identify uncertainty and report gaps even when there are zero findings.
- Keep acquisition passive, least-privileged, bounded, and local. Use explicit scopes and surface any skipped work. Treat the target kernel, files, utilities and returned data as potentially hostile. Keep privileges and capabilities narrowly scoped. Implicit elevation, automatic remediation, and host mutation for investigative convenience are prohibited.
- Treat external bundles, manifests, rules, plugins, paths, log text and model output as untrusted. Load only supported formats and trusted executable components. Enforce limits before allocating, parsing, or rendering. Keep command execution out of evidence interpretation.
- Keep the entire deterministic path functional offline. Optional AI may summarize approved findings after detection. Deny it command execution, evidence or finding modification, and remediation. External transmission of sensitive data requires explicit authorization for the destination and payload.
- Keep raw evidence, host identifiers, credentials, dumps, sensitive traces and real investigation outputs out of Git, remote services and public support channels. Use private case directories outside the checkout. Apply disclosure controls to reports and telemetry as well as raw artifacts.
- Describe observable indicators and their severity. Never declare a host clean or safe, invent compromise probabilities, or use uncalibrated confidence percentages. Provide evidence-linked guidance for a human investigator to evaluate and execute.
