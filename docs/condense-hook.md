# `vetgate run` as a Claude Code PreToolUse hook (prototype, not installed)

> **Experimental.** The recommended delivery is an instruction to the agent ("run builds and tests as `vetgate run -- <cmd>`"),
> not this rewrite hook: rewriting changes what permission rules match and is best-effort fail-closed (see Notes).
> Settings read: user, `$CLAUDE_PROJECT_DIR`, cwd and every ancestor up to the git root (`.claude/settings.json` + `settings.local.json`),
> managed settings (`managed-settings.json` and `managed-settings.d/*.json`). Registry/MDM policy is NOT read. Any unreadable source or
> undeterminable project root means no rewrite. Whitespace is collapsed before comparing with rules; tabs/CR/form feeds mean no rewrite.

`vetgate run -- <cmd>` runs the command, saves the full output to a log and prints a compact summary
(`exit=N ok|FAIL <tool> <counts> full=<path>` + failures with file:line + minimal message). Exit code = the command's.

Claude Code's `PreToolUse` hook may return `hookSpecificOutput.updatedInput`, which **replaces the whole `tool_input`**
(docs: https://code.claude.com/docs/en/hooks, "PreToolUse decision control"). `hooks/condense_pretool.py` uses it to rewrite
known noisy commands (dotnet test/build, pytest, jest/vitest/mocha, tsc, eslint, npm/pnpm/yarn test|build|lint) to `vetgate run -- <cmd>`.

Commands with pipes, redirects, `;`, `||`, `$(...)`, or anything chained after the tool call are left alone
(`cd DIR && dotnet test` is handled). the agent can always read the full log.

Settings snippet (add it yourself to `.claude/settings.json`; vetgate never writes settings):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "python /path/to/vetgate/hooks/condense_pretool.py" }
        ]
      }
    ]
  }
}
```

Notes
- The hook only rewrites (`updatedInput`); it never emits `permissionDecision`, so Claude Code's normal permission flow decides.
  Rewriting changes what permission rules match, so before rewriting the hook reads the `deny` and `ask` Bash rules from the settings
  files Claude Code loads (user, project, project-local, managed) and does NOT rewrite if any rule could match the original command
  (glob match, or the rule and the command share a prefix; bare `Bash` blocks all; an unreadable settings file also blocks: when unsure, no rewrite).
  Command patterns are anchored to exact subcommands (`dotnet test`, `npm run build`; not `npm run build:deploy` or `dotnet test-x`).
  Allow rules must be exact, e.g. `Bash(vetgate run -- dotnet test)` or `Bash(vetgate run -- dotnet test *)` (note the space before `*`);
  never `Bash(vetgate run *)`, which would auto-approve anything wrapped in `vetgate run`.
- Auto mode (docs, "PreToolUse updatedInput in auto mode"): an `updatedInput` without `permissionDecision` can be denied once with
  "a hook changed this call's input after auto mode reviewed it"; Claude can re-issue the call, and in sessions that show this text a
  settings/plugin `command` hook may change Bash calls without the denial. We accept that rather than auto-approving.
- A `cd DIR &&` prefix is accepted only with a plain path or a quoted path with no `$`, backtick, backslash, `;`, `&`, `|`, `<`, `>`;
  anything else is left untouched. Watch/long-running forms (`--watch`, `-w`, `watch`, `dotnet watch`) are never rewritten.
- A hook that fails or times out does not block the call; this one prints nothing and exits 0 on any problem.
- `VETGATE_BIN` overrides the executable name (default `vetgate`, must be on PATH). `VETGATE_CONDENSE=0` disables the rewrite.
- `vetgate run` opens the log first (path printed to stderr at start), so a run killed by the tool timeout still leaves its partial output on disk.
- Full logs go to a private per-user dir (0700, never a symlink) with 0600 files; they can contain secrets printed by your tests.
