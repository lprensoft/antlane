# Project Conventions (Antlane)

## Git Branch & Review Workflow

**Direct development on `main` is strictly prohibited.** All repository changes — including features, bug fixes, refactors, documentation, configuration, and project conventions — MUST be made on a dedicated branch created from `main`:

1. **Never Edit or Commit Directly on `main`**: Do not develop, edit files, or create direct commits on `main`. Every change MUST start from a dedicated branch created off `main`.
2. **Create a Branch from `main`**: Before making any change, create and check out a dedicated branch from `main` (e.g., `feat/<topic>`, `fix/<topic>`, `refactor/<topic>`, `docs/<topic>`, or `chore/<topic>`).
3. **Develop and Verify on the Branch**: Implement and verify changes (builds, tests, checks) on that branch.
4. **Commit Before Handing Over for Review**: When the work is complete and verified, create a clean commit (or logical series of commits) on the branch before presenting the result to the user for review.
5. **Wait for Review Before Merging or Pushing**: Do not merge the branch into `main` or push to remote repositories unless the user explicitly instructs you to do so.

## Changelog Convention (`CHANGELOG.md`)

All updates to `CHANGELOG.md` MUST strictly follow [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html), together with the release-automation rules below.

### 1. Version Headings & Ordering

- Keep releases in **reverse chronological order** (newest version on top).
- Use ISO 8601 date format `YYYY-MM-DD`:
  - Stable release: `## [x.y.z] - YYYY-MM-DD`
  - Pre-release: `## [x.y.z-beta.N] - YYYY-MM-DD`
- When accumulating changes before a release, place them under `## [Unreleased]` at the very top and fold them into the version heading upon release.

### 2. GitHub Release Workflow Constraint

- `.github/workflows/release.yml` extracts release notes starting at `^## [<version>]` and stopping at the next `^## [` line.
- **Never** use `## [` headings inside a version section body (use `###` and `####` only).

### 3. Bilingual Layout

- Every release section uses two separate subsections separated by `---`:
  1. `### 中文说明` on top
  2. `### English` below
- Avoid mixing Chinese and English inline within the same bullet; keep both language sections aligned in category structure and meaning.

### 4. Standard Categories (`####`)

Strictly use only the 6 canonical Keep a Changelog 1.1.0 categories in this order (omit empty categories; do not invent ad-hoc category names):

| Order | Chinese (`### 中文说明`) | English (`### English`) |
| :---- | :----------------------- | :---------------------- |
| 1     | `#### 新增`              | `#### Added`            |
| 2     | `#### 变更`              | `#### Changed`          |
| 3     | `#### 弃用`              | `#### Deprecated`       |
| 4     | `#### 移除`              | `#### Removed`          |
| 5     | `#### 修复`              | `#### Fixed`            |
| 6     | `#### 安全`              | `#### Security`         |

### 5. Writing Guidelines

- Write for end users and operators (observable behavior, security impact, configuration or upgrade notes) rather than pasting raw `git log` commit subjects.
- Omit changes that do not affect the end-user software itself (e.g., GitHub Actions/CI workflows, README text or screenshot updates, repository meta-files, or internal conventions/tooling).
- Do not list fixes for features newly introduced within the same release cycle under `Fixed` (`修复`). Only bugs that existed in a previously released version belong under `Fixed` (`修复`); fixes made to a new feature before it ships in a release should be folded into that feature's `Added` (`新增`) or `Changed` (`变更`) entry (or omitted if they are purely internal polish).
- Do not retroactively rewrite already-published release sections unless correcting a factual error.

### 6. Template

```markdown
## [0.1.0-beta.3] - YYYY-MM-DD

### 中文说明

#### 新增

- **简明标题**：面向用户的变化描述。

#### 变更

- **简明标题**：行为或界面的调整说明。

#### 修复

- **简明标题**：修复的问题与影响范围。

---

### English

#### Added

- **Concise Title**: User-facing description of the new capability.

#### Changed

- **Concise Title**: Description of behavioral or UI changes.

#### Fixed

- **Concise Title**: Description of the resolved issue and impact.
```

## UI Design & Geometry Conventions

1. **Rounded-Rectangle Geometry (No Pill/Capsule Controls)**: All interactive controls, chips, tags, badges, buttons, toggle switches, segmented controls, and status containers MUST use rounded rectangles rather than full-pill/capsule shapes (`border-radius: 999px` / `9999px`). Follow the established radius scale in `ui/src/styles.css`:
   - `4px`: micro inline tags (e.g., risk/feature/mode tags).
   - `6px`: badges, filter/preset chips, compact buttons, toggle tracks, segmented buttons, status chips.
   - `7px`: small controls (`--control-radius-sm`) and tooltips (`--tooltip-radius`).
   - `8px`: standard inputs, selects, buttons (`--control-radius-md`), and nested sub-panels.
   - `10px`: collapsible form panels and inline banners.
   - `12px`: cards and dialogs (`--radius-card`).
   - **Allowed exceptions for `999px` / `50%`**: tiny circular indicator dots (6–9px), thin linear progress/quota bars and scrollbar thumbs (6–7px tall), and small circular icon-only help triggers (18×18px).
2. **Consistent Collapsible Form Panels & Flex Spacing**: Collapsible sections inside `.rule-form-section` MUST reuse the shared `.rule-adv-net` / `.rule-adv-net-toggle` / `.rule-adv-net-left` / `.rule-adv-net-badges` / `.rule-adv-net-body` classes (adding `padding: 12px 14px` on custom body containers that do not use `SettingRow`), and rely on the parent container's `gap` (`.rule-form-section { gap: 10px; }`) rather than per-panel `margin-top` overrides.

## Release & Build Cache Hygiene

Cargo does not automatically garbage-collect stale build artifacts when crate metadata hashes change. Because all workspace members inherit `[workspace.package].version`, every version bump creates a new set of `incremental/`, `deps/`, and `build/` artifacts on disk.

1. **Clean Workspace Artifacts After Every Release**: Immediately after bumping the version or completing a release/packaging build, run both `cargo clean --workspace` and `cargo clean --workspace --release`. Because `cargo clean --workspace` defaults to the `dev` (`debug`) profile, running both removes stale workspace crate artifacts from `debug` and `release` while preserving cached third-party dependency builds.
2. **Keep Dev Debug Symbols Bounded**: Retain the `[profile.dev]` debug-info settings in the root `Cargo.toml` (`debug = "line-tables-only"`, with `debug = false` for third-party dependencies and `build-override`) unless full local-variable debugging is temporarily needed.
