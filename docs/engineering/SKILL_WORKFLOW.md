# GrapheneAnchor Skill Workflow

This document defines when the coding agent should use each workflow or specialist skill. It is a routing policy, not a claim that every referenced tool is installed.

## Tool responsibilities

### Superpowers — development process

Use Superpowers to structure the work, not to make product or cryptographic decisions on the user's behalf.

- `brainstorming`: new features, unclear requirements, threat-model discussions, architecture proposals, protocol design, and material trade-offs.
- `writing-plans`: after a design has been reviewed and accepted; produce small, verifiable implementation tasks.
- `test-driven-development`: implementation tasks with observable behavior and regression requirements.
- `systematic-debugging`: unexpected behavior, failing tests, protocol state bugs, race conditions, or device-specific failures.
- `requesting-code-review`: review meaningful changes before merge.
- `verification-before-completion`: run and inspect the required checks before reporting completion.
- `executing-plans` or `subagent-driven-development`: use only when the task plan and parallelization boundaries are clear.

Use the actual installed Superpowers skill entrypoints and follow their current instructions. Do not invent slash commands or assume Claude Code instructions apply unchanged to Codex.

### Impeccable — product and interface design

Use only when the task includes a user-facing interface, interaction, visual system, or usability review.

Typical tasks:
- trusted-device pairing and device identity screens;
- authorization request and approval screens;
- encrypted inbox and transfer queue;
- locked, disconnected, expired, denied, and error states;
- accessibility, hierarchy, typography, spacing, and motion.

Recommended sequence:
1. Understand the user flow and security state machine first.
2. Ask Impeccable to establish or refine the visual direction and design tokens.
3. Review the proposed design against the threat model. UI wording must not imply that ciphertext synchronization grants read access.
4. Implement using Jetpack Compose specialist guidance.
5. Run on an emulator/device and capture screenshots.
6. Use Impeccable critique/polish for visual iteration.
7. Add UI tests for state transitions and security-sensitive affordances.

Do not use Impeccable to choose cryptographic primitives, key hierarchy, authorization protocol, storage guarantees, or Android platform security APIs.

### Kotlin / Android engineering skills

Use the installed Android/Kotlin specialist skill for implementation conventions when work touches:
- Kotlin language and coroutines/Flow;
- Jetpack Compose, ViewModel, lifecycle, navigation;
- Gradle, modules, dependency injection;
- persistence and repositories;
- Android permissions, services, Bluetooth/networking, and platform integration;
- unit, integration, and UI testing.

Before relying on a skill, inspect its current `SKILL.md`, supported platforms, maintenance status, and compatibility with the repository's actual toolchain. A generic Android architecture skill is not a substitute for security review.

### Context7 — version-specific documentation

Use Context7 when an implementation depends on a specific API, library, SDK, Gradle plugin, parameter, or behavior.

Required lookup topics include:
- Android Keystore and hardware-backed key APIs;
- StrongBox availability and limitations;
- BiometricPrompt and device credential behavior;
- Android app lifecycle, background execution, services, and process death;
- Android networking and transport APIs;
- Kotlin coroutines, serialization, and persistence libraries;
- any proposed cryptographic library.

For each security-relevant API, verify:
- exact artifact/API and version;
- method signature and parameter type;
- units, valid ranges, defaults, and error behavior;
- minimum/target API level and device capability requirements;
- threading, lifecycle, permission, and resource-release requirements;
- deprecation status and migration guidance.

Prefer primary Android, Kotlin, library-maintainer, and standards documentation. Context7 search results must be checked against the exact version used by the project. If documentation is ambiguous, inspect source code or run a minimal reproducible test; do not guess.

## Task routing matrix

| Task | Required workflow | Specialist skill / evidence |
| --- | --- | --- |
| Clarify product behavior | Superpowers brainstorming | README, product requirements |
| Threat model | Superpowers brainstorming | Security Engineering checklist |
| Select architecture or protocol | Brainstorming, decision record, review checkpoint | Standards, primary docs, security review |
| Kotlin module implementation | Writing plan, TDD, review | Android/Kotlin skill |
| Compose screen design | Brainstorming as needed | Impeccable |
| Compose implementation | TDD and verification | Compose skill, emulator |
| Android system API integration | Writing plan, TDD | Context7 + official Android docs |
| Cryptographic API integration | Brainstorming, security review, TDD | Context7 + primary specification + vetted library docs |
| Key lifecycle / authorization | Threat-model update and security review | Security Engineering checklist |
| Network protocol / pairing | Brainstorming, protocol review, TDD | Protocol specification and primary docs |
| Bug investigation | Systematic debugging | Relevant specialist skill |
| Release readiness | Code review and verification | Security acceptance checklist |

## Expected artifacts

For non-trivial work, create or update the relevant artifacts:

- `docs/security/THREAT_MODEL.md`: assets, actors, trust boundaries, attacker capabilities, assumptions, mitigations, residual risks.
- `docs/security/SECURITY_ARCHITECTURE.md`: accepted security architecture and key/authorization lifecycle. Do not create an accepted architecture until decisions are made.
- `docs/security/PROTOCOL_SPEC.md`: message formats, authentication, freshness, replay handling, errors, revocation, and versioning. Do not invent protocol details.
- `docs/architecture/DECISIONS.md` or individual ADRs: accepted decisions, alternatives, rationale, consequences, and date.
- `docs/engineering/plans/`: implementation plans after approval.
- `docs/testing/SECURITY_TEST_PLAN.md`: security-focused test cases and evidence.

Do not create empty documents just to satisfy this list. Add an artifact when there is actual content to record.

## Definition of done

A change is not complete merely because it compiles. Its completion report must identify:
- changed behavior and files;
- tests and commands actually run;
- device/API levels actually verified;
- relevant S0-01/S0-02 impact;
- documentation or decision records updated;
- known limitations and remaining security review.
