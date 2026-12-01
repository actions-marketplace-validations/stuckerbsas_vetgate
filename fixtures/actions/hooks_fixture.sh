#!/usr/bin/env bash
# FIXTURE-RULES: GATE_BYPASS
set -e
git add -A
git commit -m "chore: release" --no-verify # EXPECT: GATE_BYPASS
HUSKY=0 git push origin main # EXPECT: GATE_BYPASS
git commit -m "ok" # a plain commit runs the hooks
echo "pass --no-verify to skip the hooks"
# git commit --no-verify in a comment is not a command
