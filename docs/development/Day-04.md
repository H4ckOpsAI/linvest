# Day 04

## Milestone
Collector Framework

## Objectives

- Define the collector lifecycle
- Define the collector contract
- Design collector registration and discovery
- Define dependency management
- Design dependency-aware scheduling
- Define parallel execution constraints
- Define timeout and resource management
- Define failure and degradation behavior
- Define collector provenance
- Define plugin integration

## Completed

- Designed the Collector Framework
- Defined the ICollector lifecycle
- Defined collector metadata
- Defined dependency types
- Designed DAG-based dependency management
- Separated dependency eligibility from scheduling priority
- Defined Order-of-Volatility integration
- Defined controlled parallel execution
- Defined privilege and capability requirements
- Defined timeout and resource constraints
- Defined graceful degradation
- Defined collector status handling
- Defined artifact handoff and provenance
- Defined collector isolation and plugin integration
- Defined collector versioning

## Key Architectural Decisions

- Collectors only acquire raw artifacts.
- Parsing and normalization remain downstream responsibilities.
- Required and optional dependencies are explicitly distinguished.
- Dependency constraints determine execution eligibility.
- Volatility and priority determine ordering among eligible collectors.
- Parallel execution is constrained by dependencies, resources, safety, and configuration.
- Collector failure must not unnecessarily terminate the investigation.
- AI does not participate in evidence collection.
- The framework remains offline-first and minimally invasive.

## Lessons Learned

A scalable investigation framework requires a strict collector contract and predictable execution lifecycle. Dependency-aware scheduling allows Linvest to grow its collector ecosystem without creating hard-coded execution logic in the core framework.

## Next Objective

Design the normalized evidence model and schema that converts collected artifacts into structured entities suitable for correlation and deterministic detection.
