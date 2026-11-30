# Project Language

- Keep documentation, interface copy, comments, examples, and tooling in English.
- Use language-neutral Unicode escape sequences when testing multibyte text.

# Deployment

- For build, deployment, update, or rollback tasks, first read `DEPLOY.md`.
- It records the existing server, integrated service, private configuration,
  host bind mounts, release checks, and rollback.
- Routine deployments must not dump databases, create data snapshots, copy
  data volumes, or stop middleware for backups. Keep only the previous image
  and small rollback configuration; data backup/recovery is a separate task.

# System Design Specifications

- For any work involving system design, first document the design in a specification file under the `spec/` directory before proceeding with implementation.
- Name specification files using the format `0001-{title}.md`, where `{title}` is a descriptive English title in lowercase kebab-case.
- Start numbering at `0001` and increment sequentially for each new specification (`0002`, `0003`, and so on). Use the next number after the highest existing specification number; never reuse a number.
- Write all specification content in English.
- Create the `spec/` directory if it does not exist.

# Commit Messages

- When creating, reviewing, or suggesting a commit message, first read and follow
  `COMMIT_CONVENTIONS.md`.
- Inspect the actual staged, unstaged, and untracked changes; never invent behavior,
  tests, issue references, or breaking changes.
- If only a message is requested, do not stage or commit unless explicitly asked.
