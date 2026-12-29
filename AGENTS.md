# GrapheneAnchor Agent Instructions

## Project identity

GrapheneAnchor is a security-first, cross-device data protection project. Its product definition and non-negotiable security invariants are documented in `README.md`.

The current product scope is the first end-to-end flow: a supported GrapheneOS Pixel acts as the trusted security device; a second Android device can receive and persist ciphertext; every new decryption requires the trusted device to be online, unlocked, and to authorize that specific request.

This repository is currently in product-definition and security-design work. Do not assume that a cryptographic architecture, protocol, implementation language, UI, or deployment model has been selected unless an accepted decision document says so.

## Non-negotiable constraints

1. Preserve README security invariants S0-01 and S0-02. They take precedence over convenience, performance, compatibility, and feature completeness.
2. Never silently weaken an invariant to make a prototype or test pass.
3. Never describe a design goal as implemented, proven, audited, or secure without evidence.
4. Do not invent cryptographic algorithms, API semantics, parameter units, default values, platform guarantees, or library behavior.
5. Do not design a fallback that permits offline decryption, exports the root secret, introduces a recovery backdoor, or gives an ordinary client a reusable decryption capability that survives authorization expiry.
6. Treat already displayed, processed, exported, copied, or captured plaintext as potentially exposed. Do not promise remote revocation of plaintext already obtained by a client.
7. Distinguish the trusted security device being online/unlocked from a one-time login, pairing, mount, or session-establishment check. A session must not bypass S0-02.
8. If a proposed implementation appears incompatible with S0, stop and document the conflict. Ask for a product/security decision rather than changing the requirement.

## Skill routing

Use only skills that are actually installed and readable in the current agent environment. Discover their entrypoints before invoking them; do not assume a skill name, command syntax, or installation state.

| Work type | Primary workflow / skill | Specialist support |
| --- | --- | --- |
| New feature, ambiguous requirement | Superpowers brainstorming | Read README and accepted decisions |
| Threat model and security architecture | Superpowers brainstorming and writing-plans | Security Engineering guidance; authoritative security references |
| Kotlin / Android architecture | Superpowers brainstorming and writing-plans | Android Engineering skill; Context7 |
| Android platform API or parameter | Context7 documentation lookup | Official Android/Kotlin docs; compile/runtime verification |
| Compose UI and interaction | Impeccable for design; Compose skill for implementation | Emulator, Compose UI tests, screenshot review |
| Cryptographic design or key management | Superpowers brainstorming; security review checkpoint | Primary cryptographic specifications and vetted library documentation |
| Bug or unexpected behavior | Superpowers systematic-debugging | Relevant platform/library skill; regression test |
| Implementation | Superpowers TDD and writing-plans | Load only the relevant specialist skill |
| Review and completion | Superpowers code review and verification skills | Security invariants and acceptance criteria |

Impeccable is a UI/UX design aid, not a cryptographic or security-architecture authority. Android engineering skills provide implementation conventions, not proof of cryptographic correctness. Context7 is a documentation retrieval aid, not an authority by itself: verify that retrieved documentation matches the exact dependency and Android API versions in this project.

## Required workflow for non-trivial changes

1. Read the relevant product requirements, README invariants, and accepted decision records.
2. Use Superpowers brainstorming to clarify scope, assumptions, threat boundaries, failure modes, and acceptance criteria. Do not start implementation while material requirements remain ambiguous.
3. For security-sensitive work, update or reference the threat model and identify which S0 invariants are affected.
4. For Android/Kotlin work, inspect the actual Gradle configuration, dependency versions, min/target SDK, and existing architecture before proposing changes.
5. Use Context7 and primary documentation for version-specific API details. Record the source and version for security-relevant claims and parameters.
6. Write an implementation plan with small tasks, explicit tests, and rollback/failure behavior.
7. Use TDD where applicable. Tests must cover denial paths and failure states, not only successful flows.
8. Verify with builds, tests, and device/emulator checks appropriate to the change. Never claim verification that was not run.
9. Perform code review and explicitly assess whether S0-01 or S0-02 could be violated.
10. Update documentation and decision records when behavior, assumptions, or accepted architecture changes.

## Security-sensitive change gate

Changes involving keys, cryptography, authorization, pairing, device identity, secure storage, IPC, network protocols, plaintext handling, caches, clipboard, export, or lifecycle/session behavior require an explicit security review before implementation is considered complete.

The review must state:
- assets and trust boundaries;
- attacker capabilities and assumptions;
- key and plaintext locations over time;
- authorization decision point and freshness;
- behavior on lock, disconnect, timeout, revocation, replay, tampering, and process death;
- persistence and cache behavior;
- which S0 acceptance tests cover the change;
- known residual risks and unverified assumptions.

A passing unit test or successful build is not a security proof or an independent cryptographic audit.

## UI rules

Do not begin visual design before the feature behavior and security boundaries are understood. Use Impeccable to explore and critique UI direction, then use the relevant Compose skill to implement. UI must communicate locked, pending, denied, expired, disconnected, and authorized states without implying that synchronization grants decryption permission.

## Scope discipline

Do not add dependencies, select cryptographic primitives, choose a transport protocol, or introduce a server merely because a skill recommends them. Present trade-offs and wait for an explicit decision when the choice changes the security model or product scope.
