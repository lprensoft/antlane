# Project Conventions (Antlane)

## Git Branch & Review Workflow

All subsequent feature development, bug fixes, and code changes MUST follow this branch-and-review workflow (unless the user explicitly asks to work directly on `main`):

1. **Create a Feature Branch from `main`**: Before making code changes, create and check out a dedicated branch from `main` (e.g., `feat/<topic>`, `fix/<topic>`, `refactor/<topic>`, or `chore/<topic>`).
2. **Develop and Verify on the Branch**: Implement and verify changes (builds, tests, checks) on that feature branch without committing work-in-progress directly to `main`.
3. **Commit Before Handing Over for Review**: When the work is complete and verified, create a clean commit (or logical series of commits) on the feature branch before presenting the result to the user for review.
4. **Wait for Review Before Merging or Pushing**: Do not merge the feature branch into `main` or push to remote repositories unless the user explicitly instructs you to do so.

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
