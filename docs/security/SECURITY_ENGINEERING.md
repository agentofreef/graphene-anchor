# Security Engineering Guardrails

## Status and scope

These guardrails explain how engineering work must preserve the GrapheneAnchor security goals. They do not select cryptographic algorithms, define a protocol, or claim that the product has been implemented or audited.

The canonical requirements are README S0-01 and S0-02. If this document conflicts with the README, the README wins until an explicitly reviewed product decision changes it.

## Security design principles

1. **Keep trust boundaries explicit.** Identify the trusted GrapheneOS Pixel, each ordinary client, the operating system, storage, transport, and any optional infrastructure as separate trust domains.
2. **Separate delivery from access.** Receiving or storing ciphertext must not imply authorization to decrypt it.
3. **Authorize each new decryption.** The trusted device must be online, unlocked, and approve the relevant request. A pairing event, cached token, mounted volume, or previously opened session is not sufficient.
4. **Minimize secret exposure.** Document where every key and plaintext value exists, for how long, and under which process/device boundary.
5. **Isolate resources.** A grant for one object or operation must not silently grant access to other objects or operations.
6. **Fail closed.** Missing identity, stale authorization, timeout, disconnection, malformed input, integrity failure, or uncertain state must deny new decryption.
7. **Make revocation meaningful.** Specify what stops immediately, what happens to in-flight work, and what plaintext already delivered cannot be recalled.
8. **Do not overclaim.** Hardware-backed key storage, biometric authentication, encrypted transport, and successful tests each provide specific protections; none alone proves the complete system meets S0.

## Required threat-model questions

For each security-sensitive feature, document:

- What assets are protected (root key, derived keys, ciphertext, metadata, plaintext, device identity, authorization state)?
- Who are the actors and what devices/processes do they control?
- Can an attacker control or root an ordinary client, inspect its persistent storage, instrument its process, or replay/modify network traffic?
- Is the trusted Pixel itself assumed uncompromised? What happens if it is lost, reset, locked, offline, or compromised?
- What can a malicious local app, OS component, accessibility service, backup, log, crash report, clipboard, or media cache observe?
- What is the trust boundary for pairing and device identity?
- How is request freshness established? How are replay, duplicate, delayed, reordered, and concurrent requests handled?
- How are object identity, authorization scope, expiry, and revocation bound together?
- What happens during process death, reboot, app update, clock changes, network handoff, and partial file transfer?
- Which threats are explicitly out of scope, and why?

## Android platform and cryptography API rules

Before using an Android security API or cryptographic library:

1. Identify the exact Android API level, device capability, OS build assumptions, library artifact, and library version.
2. Read the official API documentation and the relevant library documentation or specification.
3. Confirm key purpose, algorithm/mode, padding, key size, nonce/IV requirements, authentication-tag behavior, key exportability, hardware backing, StrongBox support, and failure modes as applicable.
4. Confirm user-authentication requirements, authentication validity duration, lock-state behavior, invalidation behavior, and what happens after biometric enrollment or device credential changes.
5. Confirm threading, lifecycle, process-death, and resource-cleanup behavior.
6. Add tests for unsupported hardware, denied permission/authentication, key invalidation, corrupted ciphertext, wrong associated data, stale requests, and unavailable trusted device.
7. Record the documentation source and tested environment.

Never infer that a key is hardware-backed merely because it was created with Android Keystore. Query and verify the relevant security level and device capabilities. StrongBox is optional hardware support and must not be assumed present on every supported device.

Do not roll custom cryptographic primitives or protocol constructions. Do not choose a primitive or library based only on a skill recommendation or a search snippet. A vetted library still requires correct use and review.

## Plaintext and lifecycle review

For every feature that can display or process plaintext, consider:
- memory lifetime and copies;
- temporary files and app caches;
- thumbnails, previews, media buffers, and generated derivatives;
- clipboard and share intents;
- notifications, widgets, recents/task snapshots, and accessibility surfaces;
- logs, analytics, crash reports, backups, and debugging output;
- process death, lock, timeout, disconnect, and authorization revocation.

The application should avoid persistent plaintext by default. Where plaintext must be displayed or processed, document the unavoidable exposure window and mitigations. Do not claim that memory can be perfectly or instantly wiped on a general-purpose operating system.

## Security test expectations

Tests should include both positive and negative cases. At minimum, map relevant changes to these scenarios:

- no trusted device connection -> deny new decryption;
- trusted device locked -> deny new decryption;
- no explicit approval -> deny;
- expired or revoked authorization -> deny subsequent decryption;
- replayed or stale request -> reject;
- request identity/object/scope mismatch -> reject;
- modified or truncated ciphertext -> integrity failure;
- one object's authorization does not unlock another object;
- ordinary-client persistent storage copied to another device -> no independent decryption;
- process death or network loss -> no silent fallback to offline decryption;
- interrupted transfer resumes without falsely reporting completion or corrupting confirmed queue state.

Tests provide evidence for specific properties; they are not a substitute for protocol analysis, independent security review, or cryptographic audit.

## Security review record

For each security-sensitive pull request, include:
- affected S0 requirements;
- trust boundaries and attacker assumptions;
- key/plaintext locations and lifecycle;
- authorization freshness and revocation behavior;
- failure and denial behavior;
- tests and environments actually exercised;
- residual risks and open questions;
- reviewer/approval status.

If any design cannot demonstrate how it preserves S0-01 and S0-02, keep it as a proposal and do not merge it as a completed implementation.
