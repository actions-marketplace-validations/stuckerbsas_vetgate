'use strict';

// Test helpers (kept outside test/ so `node --test` does not run them as test files).

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const NPM_DIR = path.resolve(__dirname, '..');
const BIN_DIR = path.join(NPM_DIR, 'bin');
const IS_WIN = process.platform === 'win32';

const tempDirs = [];

function mkTemp(prefix = 'vetgate-npm-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function cleanup() {
  while (tempDirs.length) fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
}

function touch(file, content = '', mode = 0o755) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  fs.chmodSync(file, mode);
  return file;
}

// Minimal environment: only what a child process needs to start, so the host PATH
// (real vetgate, uvx, pipx) never leaks into a test.
function sandboxEnv(extra = {}) {
  const env = {};
  for (const key of ['SYSTEMROOT', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE', 'LOCALAPPDATA', 'LD_LIBRARY_PATH']) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  env.PYTHONDONTWRITEBYTECODE = '1';
  env.PYTHONIOENCODING = 'utf-8';
  return { ...env, ...extra };
}

// First real Python interpreter on the host PATH, in the launcher's own candidate order.
function findHostPython() {
  const pathValue = process.env.PATH || process.env.Path || '';
  const names = IS_WIN ? [['python', []], ['py', ['-3']], ['python3', []]] : [['python3', []], ['python', []]];
  for (const [name, preArgs] of names) {
    for (const dir of pathValue.split(path.delimiter)) {
      if (!dir) continue;
      const file = path.join(dir, IS_WIN ? `${name}.exe` : name);
      if (!fs.existsSync(file)) continue;
      const r = spawnSync(file, [...preArgs, '-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'], {
        stdio: 'ignore',
        timeout: 15000,
      });
      if (r.status === 0) return { file, preArgs, dir };
    }
  }
  return null;
}

const FAKE_MAIN = `
import json, sys
args = sys.argv[1:]
data = sys.stdin.buffer.read().decode("utf-8") if "--read-stdin" in args else ""
sys.stdout.write(json.dumps({"module": __spec__.name, "argv": args, "stdin": data}, ensure_ascii=False) + "\\n")
sys.stderr.write("fake stderr line\\n")
code = 0
for a in args:
    if a.startswith("--exit="):
        code = int(a.split("=", 1)[1])
sys.exit(code)
`;

// A fake `vetgate` Python package (put on PYTHONPATH) that echoes argv / stdin and exits as asked.
function fakePythonPackage(version) {
  const root = mkTemp('vetgate-pkg-');
  const pkg = path.join(root, 'vetgate');
  touch(path.join(pkg, '__init__.py'), `__version__ = ${JSON.stringify(version)}\n`, 0o644);
  touch(path.join(pkg, '__main__.py'), FAKE_MAIN, 0o644);
  touch(path.join(pkg, 'hook.py'), FAKE_MAIN.replace('"--read-stdin" in args', 'True'), 0o644);
  touch(path.join(pkg, 'pre_commit.py'), FAKE_MAIN, 0o644);
  return root;
}

// A temp directory marked as a project root, so a stray marker in an ancestor (e.g. a *.sln left in the
// system temp dir) does not widen the launcher's untrusted root to every other temp directory.
function mkProject(prefix = 'vetgate-repo-') {
  const dir = mkTemp(prefix);
  touch(path.join(dir, 'package.json'), '{}\n', 0o644);
  return dir;
}

function runWrapper(command, args, { env, input, cwd } = {}) {
  return spawnSync(process.execPath, [path.join(BIN_DIR, `${command}.js`), ...args], {
    env,
    input: input === undefined ? '' : input,
    cwd: cwd || mkProject('vetgate-cwd-'),
    timeout: 60000,
  });
}

module.exports = {
  NPM_DIR,
  BIN_DIR,
  IS_WIN,
  mkTemp,
  mkProject,
  cleanup,
  touch,
  sandboxEnv,
  findHostPython,
  fakePythonPackage,
  runWrapper,
};
