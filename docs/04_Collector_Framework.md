# Collector Framework Design Document (Version 1.0)
## Linvest: Linux Investigation Framework

## Collector Framework Overview
The Collector Framework is the execution engine responsible for the discovery, registration, scheduling, supervision, and lifecycle management of all evidence collection modules within Linvest. Acting as the boundary between the host operating system and the internal correlation pipeline, the framework ensures that data acquisition is deterministic, strictly time-boxed, dependency-aware, and safe. It abstracts away the complexities of concurrent execution, resource constraints, and error handling, allowing individual collectors to focus entirely on the singular task of extracting raw artifacts.

## Collector Design Principles
*   **Single Responsibility**: A collector gathers one specific type of artifact (e.g., active network connections) and does not parse, normalize, or interpret the data.
*   **Fail-Safe Isolation**: The failure, crash, or hang of an individual collector must never compromise the overarching framework unless that collector is a strict prerequisite for the entire investigation.
*   **Deterministic Safety**: Collectors must execute predictably. They are forbidden from altering the system state or executing destructive actions.
*   **Dependency-Awareness**: Execution order is derived dynamically via a Directed Acyclic Graph (DAG) based on declared dependencies and volatility, not hardcoded procedural lists.

## Collector Contract / Interface
Every collector must adhere to a strict interface contract (`ICollector`). The framework interacts with plugins exclusively through this contract to guarantee predictable lifecycle transitions:
*   `Initialize()`: Perform lightweight prerequisite and environment checks (e.g., verifying required capabilities or the presence of target structures) and allocate internal resources.
*   `Collect()`: Execute the primary acquisition logic to gather the actual evidence. Yields raw artifacts.
*   `Teardown()`: Safely release file handles, memory buffers, or spawned sub-processes regardless of the outcome of `Collect()`.

## Collector Lifecycle
The framework manages each collector through a standardized, one-way state machine.

```text
  +--------------+       +---------------+       +---------------+
  |  Registered  +------->  Initialized  +------->   Scheduled   |
  +--------------+       +-------+-------+       +-------+-------+
                                 |                       |
                           +-----v-----+                 |
                           |  Skipped  <-----------------+
                           +-----------+                 |
                                                   +-----v-----+
                                                   | Executing |
                                                   +--+--+--+--+
                                                      |  |  |
                        +-----------+                 |  |  |
                        | TimedOut  <-----------------+  |  |
                        +-----------+                    |  |
                                      +-----------+      |  |
                                      |  Failed   <------+  |
                                      +-----------+         |
                                                   +--------v-------+
                                                   |    Success     |
                                                   +----------------+
```

## Collector Registration and Discovery
The framework employs a dynamic Plugin Manager for discovery. During the Bootstrap Phase:
1.  The Plugin Manager scans predefined directories (e.g., `/usr/lib/linvest/plugins/`) for manifest files (YAML/JSON).
2.  It parses the manifest to extract the Collector Metadata.
3.  The framework validates digital signatures (if strict mode is enabled) to prevent the execution of unauthorized or trojaned collectors.
4.  Valid collectors are registered into the internal module registry and made available to the Scheduler.

## Collector Metadata
Each collector provides a strict manifest declaring its operational parameters:
*   `ID`: Unique identifier (e.g., `core.network.ss`).
*   `Version`: Semantic version of the collector.
*   `Volatility`: Integer matching the Order of Volatility (1 = High, 3 = Low).
*   `Provides`: Data domain the collector acquires (e.g., `network_sockets`).
*   `Dependencies`: Other data domains or specific collectors required before this can run.
*   `Privileges`: Necessary execution privileges (e.g., `CAP_NET_ADMIN`, `EUID == 0`).
*   `Timeout`: Maximum execution time before the Supervisor issues a SIGKILL.

## Collector Dependencies
Rather than executing sequentially in a predetermined list, collectors declare their dependency requirements. The Scheduler builds a Directed Acyclic Graph (DAG) based on these declarations. Dependencies are categorized by type:
*   **Required Data**: A specific artifact format must be available.
*   **Required Capability**: A specific kernel or OS feature must be present.
*   **Required Collector**: Another specific collector must have successfully executed.
*   **Optional Dependency**: If available, the collector will use it to enrich data; if unavailable, the collector proceeds without it.

A collector is only marked as `Skipped` if a *required* prerequisite is unavailable.

## Execution Scheduling
The Scheduler evaluates the DAG and orchestrates the dispatch of collectors to the Supervisor. Dependency constraints strictly determine whether a collector is *eligible* to execute. Once eligible, volatility and priority metrics determine the actual execution ordering among eligible collectors.

### Dependency-Aware Scheduling Diagram
```text
           +-------------------------+
           | Collector A (Mem Maps)  |  [High Volatility]
           +------------+------------+
                        |
           +------------v------------+
           | Collector B (Processes) |  [High Volatility]
           +-------+---------+-------+
                   |         |
      +------------v-+     +-v------------+
      | Collector C1 |     | Collector C2 | [Medium Volatility]
      | (Network)    |     | (Open Files) | [Parallel Execution permitted]
      +------------+-+     +-+------------+
                   |         |
                   v         v
           +-------------------------+
           | Collector D (Configs)   |  [Low Volatility]
           +-------------------------+
```

### Sequential vs Parallel Execution
To minimize execution time while respecting system safety, the framework supports concurrent execution. Parallel execution is not merely based on DAG depth; the Scheduler must evaluate dependency readiness, resource requirements, safety constraints, volatility, and configured concurrency limits before dispatching multiple collectors simultaneously.
*   The framework strictly limits the maximum concurrent threads based on the Configuration Manager's hardware constraints (e.g., capping at 2 concurrent collectors on a resource-starved IoT device, or 8 on a robust server).

### Order-of-Volatility Integration
The DAG sorting algorithm explicitly weights the `Volatility` metadata. If two independent sub-graphs exist, the Scheduler prioritizes the execution of the High Volatility graph (e.g., RAM-backed structures, `/proc`) over the Low Volatility graph (e.g., `/etc` files) to minimize evidence degradation.

## Privilege and Capability Requirements
Before transitioning a collector from `Registered` to `Initialized`, the framework verifies environmental prerequisites. 
*   If a collector requires `CAP_SYS_ADMIN` but Linvest is running as an unprivileged user, the framework safely transitions the collector to `Skipped` and logs a warning. This prevents unnecessary execution panics and spamming the error logs.

## Timeout and Resource Management
The Collector Supervisor governs execution bounds:
*   **Timeboxing**: A strict wall-clock timeout is applied (e.g., 5 seconds for a network pull). Exceeding this results in the Supervisor forcefully terminating the collector context and marking it `TimedOut`.
*   **Resource Ceilings**: The framework prevents runaway collectors from causing resource exhaustion. Mechanisms such as `cgroups` may be utilized, but they are optional and deployment-dependent. Linvest must avoid unnecessarily modifying the target system to enforce limits; resource controls must themselves respect the project's minimal-impact principle.

## Failure and Degradation Handling
Robust DFIR tools must expect failure (e.g., a rootkit actively blocking `/proc` access).
*   **Graceful Degradation**: If `Collector C1` fails, any collectors that have a *required* dependency on `C1` are `Skipped`. Collectors with an *optional* dependency on `C1`, as well as the rest of the independent DAG, continue execution normally.
*   **Critical Prerequisites**: A collector can be flagged as a `Critical Prerequisite` at the Orchestrator level. If a critical collector fails, the framework may initiate an emergency halt of the collection phase to preserve system state.

## Collector Status Model
The state (Success, Failed, TimedOut, Skipped) of every collector is strictly logged and passed downstream. This allows the Detection and AI engines to understand *missing* data context (e.g., "We cannot verify network persistence because the network collector was Skipped due to lack of privileges").

## Artifact and Evidence Handoff
Collectors do not write to disk. They asynchronously push `RawArtifact` structures into a unified, thread-safe in-memory `Data Sink` provided by the State & Context Manager.
*   This decoupling ensures that slow downstream parsers do not block the rapid acquisition phase of High Volatility artifacts.

## Provenance and Execution Metadata
The framework wraps every `RawArtifact` with critical provenance metadata:
*   **Collector ID and Version**.
*   **Execution Timestamp (Start and End in UTC)**.
*   **Execution Duration**.
*   **Acquisition Method** (e.g., `API Read`, `Binary Exec`).
This ensures strong provenance and auditability, allowing analysts to trace any specific anomaly back to the millisecond and method of its acquisition, thereby improving traceability without falsely guaranteeing absolute forensic integrity.

## Collector Isolation and Safety
To protect the core framework:
*   Collectors execute in isolated threads or lightweight processes managed by the Supervisor.
*   Unhandled exceptions or panics within a `Collect()` call are caught by the Supervisor, preventing the crash from bubbling up to the Core Orchestrator. The collector is marked `Failed`, the stack trace is recorded in internal telemetry, and execution proceeds.

## Plugin Integration
The architecture is designed to support a robust open-source ecosystem. External contributors can develop collectors by conforming to the `ICollector` interface and providing the required metadata manifest. Because the framework dynamically builds the execution DAG, newly added plugins are automatically scheduled correctly based on their declared dependencies without modifying core framework code.

## Collector Versioning
Collectors use Semantic Versioning (SemVer). The framework allows version constraints in dependency declarations (e.g., `Requires: core.process >= 1.2.0`). This ensures that as parsers and normalized schemas evolve, they only interact with compatible raw artifact formats.

## Future Extensibility
While Version 1 prioritizes local, in-memory execution, the Collector Framework's decoupled Supervisor and Data Sink architecture is explicitly designed to support future RPC/gRPC transitions. This will eventually allow the core framework to dispatch collection requests to lightweight remote agents across an enterprise fleet, securely piping raw artifacts back to a centralized normalization and correlation engine.
