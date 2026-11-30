# Commit Conventions

Use this guide whenever creating, reviewing, or suggesting a commit message. The project
follows [Conventional Commits](https://www.conventionalcommits.org/).

## Required Process

1. Inspect `git status --short`, `git diff --staged`, and `git diff`. When untracked files
   are part of the change, inspect their contents as well.
2. Review recent `git log` output only to understand repository style. This guide takes
   precedence.
3. Group changes by logical intent. If the diff contains unrelated work, propose separate
   commits and messages instead of hiding everything under one broad subject.
4. Derive every statement from the actual diff. Never invent behavior, test results, issue
   numbers, or breaking changes.
5. If only a message is requested, do not stage or commit unless explicitly asked.

## Format

```text
<type>(<scope>): <subject>

<optional body>

<optional footer>
```

- Use English throughout.
- Keep the complete header at 72 characters or fewer.
- Write the subject in the imperative mood and lowercase, with no trailing period.
- Add a scope when it clarifies the affected area; omit it when the change is broad.
- Use a short, stable, lowercase scope such as `account`, `baby`, `caregiver`, `api`, `db`,
  `email`, `platform`, or `spec`. Do not use file names as scopes.
- Separate the header, body, and footer with one blank line.
- Wrap body lines at 72 characters.
- Do not use emoji.

## Types

| Type | Use for |
|---|---|
| `feat` | A user-visible feature or new capability |
| `fix` | A bug fix or behavioral correction |
| `docs` | Documentation-only changes, including `spec/` and `README.md` |
| `style` | Formatting or whitespace changes with no behavior change |
| `refactor` | Code restructuring with no feature or bug fix |
| `perf` | A performance improvement |
| `test` | Adding or correcting tests only |
| `build` | Build system, dependency, or packaging changes |
| `ci` | CI configuration or automation changes |
| `chore` | Routine maintenance that fits no other type |
| `revert` | Reverting an earlier commit |

Use `docs`, not `doc`. Use `chore` sparingly and never as a catch-all for unrelated changes.

## Body And Footer

- The body is optional. Add it when the change is non-obvious or affects several areas.
- Explain what changed and why it matters, not a line-by-line description of the diff.
- Use short bullet points for multiple notable changes.
- Mention schema, API, configuration, or compatibility implications when relevant.
- Mark a breaking change with `!` after the type or scope, and include a footer:

  ```text
  BREAKING CHANGE: describe the incompatible behavior and migration path
  ```

- Reference issues only when the user provides them or they appear in the task context:

  ```text
  Refs: #123
  ```

## Quality Checks

Before presenting a message, verify that:

- the subject accurately describes the primary intent;
- every body statement is supported by the diff;
- unrelated changes are not hidden under `chore` or another broad type;
- the header is at most 72 characters;
- the message reads naturally without referring to "this commit" or "these changes".

## Examples

```text
feat(baby): add caregiver-scoped profile CRUD
```

```text
fix(auth): reject refresh tokens from revoked sessions
```

```text
docs(spec): define caregiver invitation permissions
```

```text
feat(caregiver)!: replace member status with access roles

Represent membership as owner, caregiver, or viewer and enforce write
permissions consistently across the application and HTTP layers.

BREAKING CHANGE: the caregiver API now returns `access_role` instead of
the previous `status` field.
```
