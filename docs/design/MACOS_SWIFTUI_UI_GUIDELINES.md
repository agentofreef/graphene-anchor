# macOS SwiftUI UI Design Workflow

> Scope: user-facing macOS application screens and interactions implemented with SwiftUI.
>
> This document defines a design and implementation workflow. It does not select GrapheneAnchor's cryptographic architecture, transport protocol, persistence model, or overall application architecture.

## 1. Design goals

GrapheneAnchor's macOS experience should feel like a carefully designed native Mac application, not an iPhone interface enlarged to fill a desktop window.

The interface should communicate the product's central distinction clearly:

- Synchronization means ciphertext has arrived.
- Authorization means a specific operation has been approved.
- Decryption means plaintext is being made available for a bounded operation.
- These states are separate and must never be visually conflated.

Design priorities:

1. Native macOS interaction patterns and platform conventions.
2. High visual quality: deliberate hierarchy, typography, spacing, restrained materials, and precise alignment.
3. Information density appropriate to desktop workflows without clutter.
4. Keyboard-first operation for frequent actions, with discoverable menus and shortcuts.
5. Clear and accessible locked, pending, denied, expired, disconnected, and error states.
6. Honest security communication: no UI should imply that delivered ciphertext is readable or that already displayed plaintext can be remotely recalled.

## 2. Skill responsibilities

Use skills only after confirming they are installed and reading their current `SKILL.md` instructions. Repository links below identify candidate upstream projects; they do not guarantee the skill is installed, maintained, or compatible with the current agent.

### Primary design skill: Wholiver / swiftui-design-skill

Repository: https://github.com/wholiver/swiftui-design-skill

Use for:
- exploring distinct visual directions before implementation;
- establishing a coherent visual language and design tokens;
- reviewing hierarchy, typography, spacing, composition, and originality;
- avoiding generic, repetitive AI-generated layouts;
- critiquing and polishing completed screens.

This is the primary UI-design specialist. Ask it to propose alternatives and explain trade-offs before settling on a direction. Do not treat its output as a substitute for Apple's platform guidance.

### Product UX workflow: Impeccable

Use Impeccable when:
- defining a new user journey or screen;
- deciding information hierarchy and interaction clarity;
- creating or refining a design system;
- critiquing an existing interface;
- polishing visual details after implementation.

Impeccable should guide product UX and design quality. It must not make cryptographic, authorization, key-management, or platform-security decisions.

### SwiftUI implementation skill: AvdLee / SwiftUI-Agent-Skill

Repository: https://github.com/AvdLee/SwiftUI-Agent-Skill

Use after the design direction and interaction model are understood:
- implement views and reusable components;
- choose appropriate SwiftUI state and data-flow patterns consistent with the existing codebase;
- implement navigation, sheets, lists, toolbars, commands, animations, and accessibility;
- review SwiftUI performance and lifecycle behavior.

It is an implementation specialist, not the source of truth for visual direction or security properties.

### Apple-platform guidance: ameyalambat / swiftui-skills

Repository: https://github.com/ameyalambat/swiftui-skills

Use as a supplemental reference for Apple-platform patterns and APIs, such as SwiftUI, Swift concurrency, SwiftData, App Intents, WidgetKit, StoreKit, and Liquid Glass where relevant.

Verify the actual skill contents and source provenance before relying on any generated guidance. For macOS behavior, prefer current Apple Developer Documentation and the Human Interface Guidelines for macOS.

### Process orchestration: Superpowers

Use Superpowers to structure the work:
- `brainstorming`: clarify the screen's purpose, user journey, states, constraints, and design alternatives;
- `writing-plans`: create an implementation plan after the design is accepted;
- `test-driven-development`: implement behavior with appropriate tests;
- `systematic-debugging`: investigate unexpected UI or state behavior;
- `requesting-code-review` and `verification-before-completion`: review and verify before declaring completion.

Use the actual installed skill entrypoints. Do not assume slash-command syntax from another coding agent.

## 3. Skill routing: when to use what

| Task | Workflow | Specialist |
| --- | --- | --- |
| New macOS screen or flow | Superpowers brainstorming | Impeccable + Wholiver |
| Explore visual directions | Design exploration | Wholiver |
| Define product UX and hierarchy | Brainstorming / UX review | Impeccable |
| Implement SwiftUI views | Approved plan + TDD | AvdLee |
| Use macOS-specific controls and APIs | Plan + documentation lookup | Apple HIG / Apple Developer Documentation + Apple skills |
| Add keyboard shortcuts and commands | Interaction design + verification | AvdLee + Apple documentation |
| Refine typography, spacing, materials | Critique and polish | Wholiver + Impeccable |
| Fix layout or state bugs | Systematic debugging | AvdLee |
| Validate responsive window layouts | Verification | Runtime screenshots + UI tests |
| Review security-related screen states | Security review | Project security requirements; never delegate security truth to a design skill |

Do not load every skill for every task. Load the smallest set that covers the work.

## 4. Required design workflow

### Phase A — Understand the task

Before drawing or coding, answer:

- Who is using this screen, and what are they trying to accomplish?
- What is the primary action?
- What information must be visible at a glance?
- What are the empty, loading, success, failure, locked, pending, denied, expired, and disconnected states?
- Which actions are reversible, destructive, or security-sensitive?
- What should happen with keyboard-only use?
- Does this belong in the main window, a sheet, a separate window, a settings scene, or a menu-bar extra?

Use Superpowers brainstorming. Read the product README and relevant security requirements. Do not infer unspecified security behavior from the desired visual design.

### Phase B — Establish the visual direction

Use Wholiver and Impeccable to:
1. Propose two or three meaningfully different design directions when the direction is not already established.
2. Explain hierarchy, density, typography, color, materials, and interaction rationale.
3. Select a direction based on the product's purpose and macOS conventions.
4. Define reusable tokens and component rules before building many screens.
5. Record accepted choices in the project's design documentation.

Avoid choosing a style merely because it is fashionable. Materials, blur, gradients, shadows, and animation must support hierarchy and task focus.

### Phase C — Design for macOS, not iOS

Consider the following platform-specific patterns:

- **Window structure:** define a sensible default size, minimum size, resizing behavior, and behavior at narrow and wide aspect ratios.
- **Sidebar and navigation:** use a sidebar when it helps users move between durable content areas; provide a useful content layout when the sidebar is collapsed.
- **Toolbar:** place frequent contextual actions in the toolbar; avoid turning it into a row of unrelated buttons.
- **Menus and commands:** expose standard actions through menu commands and meaningful keyboard shortcuts. Do not make essential actions mouse-only.
- **Sheets and dialogs:** use sheets for focused, contextual tasks; reserve alerts for concise decisions or errors. Avoid stacking modal layers.
- **Settings:** organize preferences into understandable groups and use native settings conventions.
- **Tables, lists, and detail views:** use desktop-appropriate information density, selection behavior, sorting, context menus, and detail panes when they improve the task.
- **Drag and drop:** support it only where it has a clear user benefit and provide a non-drag alternative.
- **Multi-window behavior:** decide whether a task needs a separate window and define restoration and ownership behavior.
- **Menu-bar extra:** use only if a persistent lightweight status or quick action is genuinely useful; do not duplicate the entire main app there.
- **Pointer and keyboard:** support hover, focus, selection, context menus, keyboard navigation, and clear focus indicators.
- **Accessibility:** support VoiceOver, keyboard access, sufficient contrast, scalable text where appropriate, and reduced motion.

Do not simply stretch an iPhone screen to desktop width. Use the additional space to improve navigation, comparison, preview, and task efficiency.

### Phase D — Define security-state presentation

For GrapheneAnchor, every relevant screen must distinguish at least these concepts:

| State | Meaning | UI communication |
| --- | --- | --- |
| Not paired | No trusted relationship has been established | Explain setup; do not imply trust |
| Disconnected | Trusted device cannot currently be reached | Show that new decryption is unavailable |
| Locked | Trusted device is reachable but not unlocked | Clearly distinguish from disconnected |
| Awaiting approval | A specific request is pending | Identify the requested object and operation |
| Denied | The trusted device rejected the request | Explain denial without suggesting a bypass |
| Expired / revoked | Previously granted authorization is no longer valid | Require a fresh valid authorization |
| Ciphertext received | Data transfer completed, but no decryption was granted | Show receipt/sync separately from readability |
| Authorized operation | A bounded operation was explicitly approved | Show the scope and current status accurately |
| Error / integrity failure | Request or data could not be safely processed | Fail closed; do not offer an insecure fallback |

Never use a green “synced” or “success” state in a way that implies plaintext is available. Do not promise that content already displayed, copied, exported, or captured can be remotely revoked.

### Phase E — Implement

After design approval:
1. Use Superpowers writing-plans to split implementation into small tasks.
2. Use AvdLee's SwiftUI skill for SwiftUI implementation guidance.
3. Use Apple Developer Documentation for exact API behavior and current platform requirements.
4. Reuse the project's established architecture and dependencies; do not introduce new architectural patterns solely because a skill suggests them.
5. Keep view composition, state ownership, and side effects explicit.
6. Add tests for meaningful state transitions and interaction behavior.
7. Keep security decisions in the security/domain layer; views render state and dispatch user intent rather than inventing authorization rules.

### Phase F — Visual and functional verification

Run the app and inspect actual macOS runtime output. Do not accept code inspection alone as visual verification.

At minimum, review:
- default, minimum, and wide window sizes;
- sidebar visible and collapsed states where applicable;
- light and dark appearance;
- empty, populated, loading, error, locked, disconnected, pending, denied, and expired states;
- keyboard navigation and shortcuts;
- VoiceOver labels and focus order;
- reduced-motion behavior;
- truncation, long filenames, localization expansion, and narrow content areas.

Capture screenshots for representative states. Use screenshot comparison as evidence, not as the only quality measure. Re-run after each significant visual correction.

Finish with Impeccable critique/polish and Superpowers verification-before-completion. Report only checks actually performed.

## 5. Design system requirements

Create a small, consistent design system before scaling to multiple pages:

- semantic color tokens for background, surface, elevated surface, primary text, secondary text, separator, accent, warning, and destructive states;
- typography roles for window title, section heading, body, secondary text, metadata, and monospaced technical values;
- spacing scale and alignment rules;
- corner-radius and control-height rules appropriate to macOS;
- material, border, and shadow usage rules;
- reusable components for status indicators, authorization requests, device identity, transfer progress, empty states, and errors.

Prefer semantic tokens over scattered hard-coded values. Do not force iOS tab-bar or navigation patterns into macOS when native Mac conventions are more appropriate.

## 6. Definition of done

A macOS UI task is complete only when:

- the user journey and states are documented;
- the design direction is accepted;
- the implementation follows macOS interaction conventions;
- security states are accurate and unambiguous;
- representative window sizes and appearance modes have been run and inspected;
- relevant interaction/accessibility tests pass;
- screenshots or other visual evidence are available for review;
- known limitations are stated;
- no security property is claimed solely because the UI looks correct.

## 7. Upstream skill references

- Wholiver SwiftUI Design Skill: https://github.com/wholiver/swiftui-design-skill
- AvdLee SwiftUI Agent Skill: https://github.com/AvdLee/SwiftUI-Agent-Skill
- Apple-oriented SwiftUI Skills: https://github.com/ameyalambat/swiftui-skills
- Impeccable: https://github.com/pbakaus/impeccable
- Superpowers: https://github.com/obra/superpowers
- Apple Human Interface Guidelines: https://developer.apple.com/design/human-interface-guidelines/
- Apple SwiftUI documentation: https://developer.apple.com/documentation/swiftui
