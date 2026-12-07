"""`vetgate rules`: split a large CLAUDE.md into always-loaded rules and path-scoped rule files.

Claude Code loads `.claude/rules/*.md` files that carry a `paths:` frontmatter only when the agent reads or
edits a matching file. `vetgate rules split` moves the long detail of a rule (dated exceptions, conditions,
history) into such a file, keeps the rule's headline in CLAUDE.md with a one-line pointer, and infers the
`paths:` globs from the code the detail names (graph symbols, tables, file paths and string literals).
A rule whose inferred paths would match most of the repo stays inline: loading it on demand saves nothing.
"""
