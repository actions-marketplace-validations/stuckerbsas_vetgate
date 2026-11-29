'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const launcher = require('../lib/launcher');
const {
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
} = require('../testlib/fakes');

const { resolve, PKG_VERSION, PY_BOOTSTRAP, EXIT_NOT_FOUND, EXIT_NOT_EXECUTABLE, GUARD_VAR } = launcher;
const hostPython = findHostPython();
const noProbe = () => null;

test.after(cleanup);

// ---------------------------------------------------------------- resolution order (no process spawned)

function winResolve(command, env, opts = {}) {
  return resolve(command, { platform: 'win32', probePython: noProbe, probeVersion: noProbe, ...opts, env });
}

test('win32: VETGATE_BIN wins over PATH and python', () => {
  const dir = mkTemp();
  const explicit = touch(path.join(dir, 'custom', 'vetgate.exe'));
  touch(path.join(dir, 'path', 'vetgate.exe'));
  const r = winResolve('vetgate', { VETGATE_BIN: explicit, Path: path.join(dir, 'path') }, {
    probePython: () => ({ version: PKG_VERSION }),
  });
  assert.equal(r.file, explicit);
  assert.equal(r.source, 'VETGATE_BIN');
});

test('win32: PATH is read case-insensitively and only .exe is accepted (npm .cmd shims are skipped)', () => {
  const dir = mkTemp();
  const shims = path.join(dir, 'npm-prefix');
  touch(path.join(shims, 'vetgate.cmd'), '@echo off\r\n');
  touch(path.join(shims, 'vetgate.ps1'), '');
  const scripts = path.join(dir, 'Scripts');
  const exe = touch(path.join(scripts, 'vetgate.exe'));
  const r = winResolve('vetgate', { Path: `${shims};"${scripts}"` });
  assert.equal(r.file, exe);
  assert.equal(r.source, 'PATH');
  assert.deepEqual(r.args, []);
});

test('win32: python candidates are tried in order python, py -3, python3', () => {
  const dir = mkTemp();
  const python = touch(path.join(dir, 'a', 'python.exe'));
  const py = touch(path.join(dir, 'b', 'py.exe'));
  const env = { PATH: `${path.join(dir, 'a')};${path.join(dir, 'b')}` };
  const seen = [];
  const r = winResolve('vetgate-hook', env, {
    probePython: (file, preArgs, module) => {
      seen.push([file, preArgs, module]);
      return file === py ? { version: PKG_VERSION } : null;
    },
  });
  assert.deepEqual(seen, [
    [python, [], 'vetgate.hook'],
    [py, ['-3'], 'vetgate.hook'],
  ]);
  assert.equal(r.file, py);
  assert.deepEqual(r.args, ['-3', '-c', PY_BOOTSTRAP, 'vetgate.hook']);
  assert.equal(r.version, PKG_VERSION);
});

test('win32: PATH console script wins over python -m', () => {
  const dir = mkTemp();
  touch(path.join(dir, 'py.exe'));
  const exe = touch(path.join(dir, 'vetgate-pre-commit.exe'));
  const r = winResolve('vetgate-pre-commit', { PATH: dir }, { probePython: () => ({ version: PKG_VERSION }) });
  assert.equal(r.file, exe);
});

test('win32: recursion guard skips the PATH step', () => {
  const dir = mkTemp();
  touch(path.join(dir, 'vetgate.exe'));
  const python = touch(path.join(dir, 'python.exe'));
  const r = winResolve('vetgate', { PATH: dir, [GUARD_VAR]: '1' }, { probePython: () => ({ version: PKG_VERSION }) });
  assert.equal(r.file, python);
  assert.deepEqual(r.args, ['-c', PY_BOOTSTRAP, 'vetgate']);
});

test('win32: VETGATE_BIN pointing to a .cmd shim is rejected (126)', () => {
  const dir = mkTemp();
  const cmd = touch(path.join(dir, 'vetgate.cmd'), '@echo off\r\n');
  assert.throws(() => winResolve('vetgate', { VETGATE_BIN: cmd, PATH: '' }), (e) => {
    assert.equal(e.exitCode, EXIT_NOT_EXECUTABLE);
    assert.match(e.message, /\.exe/);
    return true;
  });
});

test('hook / pre-commit use their own variable, else the sibling of VETGATE_BIN', () => {
  const dir = mkTemp();
  const main = touch(path.join(dir, 'Scripts', 'vetgate.exe'));
  const hook = touch(path.join(dir, 'Scripts', 'vetgate-hook.exe'));
  const own = touch(path.join(dir, 'other', 'my-hook.exe'));
  assert.equal(winResolve('vetgate-hook', { VETGATE_BIN: main }).file, hook);
  assert.equal(winResolve('vetgate-hook', { VETGATE_BIN: main, VETGATE_HOOK_BIN: own }).file, own);
  // Sibling missing: hard error, no silent fallthrough to PATH / python.
  assert.throws(() => winResolve('vetgate-pre-commit', { VETGATE_BIN: main }), (e) => e.exitCode === EXIT_NOT_FOUND);
});

test('VETGATE_BIN set to a missing file is a hard error (127), no fallthrough', () => {
  const dir = mkTemp();
  touch(path.join(dir, 'vetgate.exe'));
  assert.throws(
    () => winResolve('vetgate', { VETGATE_BIN: path.join(dir, 'nope.exe'), PATH: dir }),
    (e) => e.exitCode === EXIT_NOT_FOUND && /VETGATE_BIN/.test(e.message),
  );
});

test('ephemeral runners are opt-in: pipx first, then uvx, pinned to the npm version', () => {
  const dir = mkTemp();
  const uvx = touch(path.join(dir, 'uv', 'uvx.exe'));
  const pipx = touch(path.join(dir, 'px', 'pipx.exe'));
  const both = { PATH: `${path.join(dir, 'uv')};${path.join(dir, 'px')}` };
  assert.throws(() => winResolve('vetgate', both), (e) => e.exitCode === EXIT_NOT_FOUND);
  const r1 = winResolve('vetgate', { ...both, VETGATE_NPM_EPHEMERAL: '1' });
  assert.equal(r1.file, pipx);
  assert.deepEqual(r1.args, ['run', '--spec', `vetgate==${PKG_VERSION}`, 'vetgate']);
  const r2 = winResolve('vetgate-hook', { PATH: path.join(dir, 'uv'), VETGATE_NPM_EPHEMERAL: 'true' });
  assert.equal(r2.file, uvx);
  assert.deepEqual(r2.args, ['--from', `vetgate==${PKG_VERSION}`, 'vetgate-hook']);
  assert.throws(() => winResolve('vetgate', { ...both, VETGATE_NPM_EPHEMERAL: '0' }));
});

test('version is probed only for the vetgate command and can be skipped', () => {
  const dir = mkTemp();
  touch(path.join(dir, 'vetgate.exe'));
  touch(path.join(dir, 'vetgate-hook.exe'));
  let calls = 0;
  const probeVersion = () => {
    calls += 1;
    return '0.1.0';
  };
  assert.equal(winResolve('vetgate', { PATH: dir }, { probeVersion }).version, '0.1.0');
  assert.equal(winResolve('vetgate-hook', { PATH: dir }, { probeVersion }).version, null);
  assert.equal(winResolve('vetgate', { PATH: dir, VETGATE_NPM_SKIP_VERSION_CHECK: '1' }, { probeVersion }).version, null);
  assert.equal(calls, 1);
});

test('win32: relative PATH entries and PATH entries inside the cwd are ignored', () => {
  const repo = mkProject();
  touch(path.join(repo, 'node_modules', '.bin', 'vetgate.exe'));
  touch(path.join(repo, 'python.exe'));
  touch(path.join(repo, 'tools', 'uvx.exe'));
  const outside = mkTemp();
  const python = touch(path.join(outside, 'python.exe'));
  const env = {
    PATH: ['.', 'node_modules\\.bin', path.join(repo, 'node_modules', '.bin'), repo, path.join(repo, 'tools'), outside].join(';'),
    VETGATE_NPM_EPHEMERAL: '1',
  };
  const r = winResolve('vetgate', env, { cwd: repo, probePython: () => ({ version: PKG_VERSION }) });
  assert.equal(r.file, python);
  assert.throws(() => winResolve('vetgate', env, { cwd: repo }), (e) => {
    assert.equal(e.exitCode, EXIT_NOT_FOUND);
    assert.match(e.message, /Ignored untrusted PATH entries \(inside the current project/);
    assert.ok(e.message.includes(path.join(repo, 'node_modules', '.bin')));
    return true;
  });
});

test('home directory or filesystem root as cwd: PATH entries below it stay usable', () => {
  const home = require('node:os').homedir();
  const dir = mkTemp();
  const found = touch(path.join(dir, 'vetgate.exe'));
  const root = path.parse(dir).root;
  assert.equal(winResolve('vetgate', { PATH: dir }, { cwd: root }).file, found);
  if (dir.toLowerCase().startsWith(home.toLowerCase() + path.sep)) {
    assert.equal(winResolve('vetgate', { PATH: dir }, { cwd: home }).file, found);
  }
});

test('win32: the activated virtualenv inside the cwd is still trusted', () => {
  const repo = mkProject();
  const exe = touch(path.join(repo, '.venv', 'Scripts', 'vetgate.exe'));
  touch(path.join(repo, 'other', 'vetgate.exe'));
  const env = {
    PATH: `${path.join(repo, 'other')};${path.join(repo, '.venv', 'Scripts')}`,
    VIRTUAL_ENV: path.join(repo, '.venv'),
  };
  assert.equal(winResolve('vetgate', env, { cwd: repo }).file, exe);
});

test('isInside compares whole segments: a "..foo" directory inside the root is inside', () => {
  const base = mkTemp();
  const root = path.join(base, 'repo');
  fs.mkdirSync(path.join(root, '..foo', 'bin'), { recursive: true });
  fs.mkdirSync(path.join(base, '..foo'), { recursive: true });
  fs.mkdirSync(path.join(base, 'repo-evil'), { recursive: true });
  for (const platform of IS_WIN ? ['win32'] : ['linux', 'win32']) {
    assert.equal(launcher.isInside(path.join(root, '..foo', 'bin'), root, platform), true, platform);
    assert.equal(launcher.isInside(path.join(root, '..foo'), root, platform), true, platform);
    assert.equal(launcher.isInside(root, root, platform), true, platform);
    assert.equal(launcher.isInside(path.join(base, '..foo'), root, platform), false, platform);
    assert.equal(launcher.isInside(path.join(base, 'repo-evil'), root, platform), false, platform);
    assert.equal(launcher.isInside(base, root, platform), false, platform);
  }
});

test('isInside with Windows-style paths (platform parameter, any host)', () => {
  const inside = (c, r) => launcher.isInside(c, r, 'win32');
  assert.equal(inside('C:\\Repo\\..foo\\bin', 'C:\\Repo'), true);
  assert.equal(inside('c:\\repo\\SUB', 'C:\\Repo'), true);
  assert.equal(inside('C:/Repo/sub', 'C:\\Repo'), true);
  assert.equal(inside('C:\\Repo', 'c:\\repo\\'), true);
  assert.equal(inside('C:\\..foo', 'C:\\Repo'), false);
  assert.equal(inside('C:\\Repo-evil', 'C:\\Repo'), false);
  assert.equal(inside('C:\\Repo\\..\\x', 'C:\\Repo'), false);
  assert.equal(inside('C:/Repo/../x', 'C:\\Repo'), false);
  assert.equal(inside('D:\\Repo\\sub', 'C:\\Repo'), false);
  assert.equal(inside('C:\\', 'C:\\Repo'), false);
});

test('isInside resolves symlinks / junctions of existing paths', (t) => {
  const base = mkTemp();
  const real = path.join(base, 'real-repo');
  fs.mkdirSync(path.join(real, 'bin'), { recursive: true });
  const link = path.join(base, 'link-repo');
  try {
    fs.symlinkSync(real, link, 'junction');
  } catch {
    t.skip('cannot create a symlink / junction');
    return;
  }
  const platform = IS_WIN ? 'win32' : 'linux';
  assert.equal(launcher.isInside(path.join(link, 'bin'), real, platform), true);
  assert.equal(launcher.isInside(path.join(real, 'bin'), link, platform), true);
  assert.equal(launcher.isInside(link, path.join(real, 'bin'), platform), false);
});

test('win32: PATH entries anywhere in the project root above the cwd are ignored', () => {
  const repo = mkTemp('vetgate-repo-');
  touch(path.join(repo, 'App.sln'), '', 0o644);
  const cwd = path.join(repo, 'src', 'module');
  fs.mkdirSync(cwd, { recursive: true });
  touch(path.join(repo, 'tools', 'vetgate.exe'));
  touch(path.join(repo, 'tools', 'python.exe'));
  const outside = mkProject('vetgate-outside-');
  const exe = touch(path.join(outside, 'bin', 'vetgate.exe'));
  const env = { PATH: `${path.join(repo, 'tools')};${path.join(outside, 'bin')}` };
  assert.equal(winResolve('vetgate', env, { cwd }).file, exe);
  assert.throws(() => winResolve('vetgate', { PATH: path.join(repo, 'tools') }, { cwd }), (e) => {
    assert.equal(e.exitCode, EXIT_NOT_FOUND);
    assert.ok(e.message.includes(path.join(repo, 'tools')), e.message);
    return true;
  });
});

test('project markers: .git, pyproject.toml, composer.json, *.csproj; home is not a project root', () => {
  for (const marker of ['.git', 'pyproject.toml', 'composer.json', 'Web.csproj']) {
    const repo = mkTemp('vetgate-repo-');
    touch(path.join(repo, marker), '', 0o644);
    const cwd = path.join(repo, 'deep', 'er');
    fs.mkdirSync(cwd, { recursive: true });
    touch(path.join(repo, 'bin', 'vetgate.exe'));
    assert.throws(() => winResolve('vetgate', { PATH: path.join(repo, 'bin') }, { cwd }), (e) => e.exitCode === EXIT_NOT_FOUND, marker);
  }
  // A marker in the home directory (dotfiles repo) does not distrust everything below home.
  const home = mkTemp('vetgate-home-');
  touch(path.join(home, '.git', 'HEAD'), '', 0o644);
  const exe = touch(path.join(home, '.local', 'bin', 'vetgate.exe'));
  const cwd = path.join(home, 'scratch');
  fs.mkdirSync(cwd);
  assert.equal(winResolve('vetgate', { PATH: path.join(home, '.local', 'bin') }, { cwd, home }).file, exe);
});

test('win32: node_modules/.bin at or above the cwd is ignored, even from home; elsewhere it is allowed', () => {
  const home = mkTemp('vetgate-home-');
  touch(path.join(home, 'node_modules', '.bin', 'vetgate.exe'));
  const work = path.join(home, 'work', 'proj');
  touch(path.join(work, 'package.json'), '{}', 0o644);
  touch(path.join(home, 'work', 'node_modules', '.bin', 'python.exe'));
  const other = mkProject('vetgate-npx-');
  const npxBin = touch(path.join(other, 'node_modules', '.bin', 'vetgate.exe'));
  const ancestors = [path.join(home, 'node_modules', '.bin'), path.join(home, 'work', 'node_modules', '.bin')];
  const env = { PATH: ancestors.join(';') };
  const cases = [
    [work, env],
    [home, { PATH: ancestors[0] }],
  ];
  for (const [cwd, caseEnv] of cases) {
    assert.throws(() => winResolve('vetgate', caseEnv, { cwd, home, probePython: () => ({ version: PKG_VERSION }) }), (e) => {
      assert.equal(e.exitCode, EXIT_NOT_FOUND);
      assert.ok(e.message.includes(ancestors[0]), e.message);
      return true;
    });
  }
  // An unrelated node_modules/.bin (e.g. the npx cache) is not above the cwd.
  assert.equal(winResolve('vetgate', { PATH: [...ancestors, path.dirname(npxBin)].join(';') }, { cwd: work, home }).file, npxBin);
  // VETGATE_BIN naming it explicitly is allowed.
  const explicit = path.join(home, 'node_modules', '.bin', 'vetgate.exe');
  assert.equal(winResolve('vetgate', { ...env, VETGATE_BIN: explicit }, { cwd: work, home }).file, explicit);
});

test('win32: a node_modules/.bin in the cwd stays skipped with VIRTUAL_ENV set and from home', () => {
  const repo = mkProject();
  touch(path.join(repo, 'node_modules', '.bin', 'vetgate.exe'));
  const env = { PATH: path.join(repo, 'node_modules', '.bin'), VIRTUAL_ENV: path.join(repo, 'node_modules') };
  assert.throws(() => winResolve('vetgate', env, { cwd: repo }), (e) => e.exitCode === EXIT_NOT_FOUND);
  // Also when the cwd is home (no untrusted root): the node_modules/.bin rule still applies.
  assert.throws(() => winResolve('vetgate', env, { cwd: repo, home: repo }), (e) => e.exitCode === EXIT_NOT_FOUND);
});

test('win32: a "..foo" directory inside the project is not mistaken for outside it', () => {
  const repo = mkProject();
  touch(path.join(repo, '..foo', 'bin', 'vetgate.exe'));
  assert.throws(() => winResolve('vetgate', { PATH: path.join(repo, '..foo', 'bin') }, { cwd: repo }), (e) => e.exitCode === EXIT_NOT_FOUND);
});

function tryLink(target, link) {
  fs.mkdirSync(path.dirname(link), { recursive: true });
  try {
    fs.symlinkSync(target, link, 'junction');
    return true;
  } catch {
    return false;
  }
}

test('win32: a node_modules linked outside the project (pnpm store, junction) is still skipped', (t) => {
  const repo = mkProject();
  const store = mkProject('vetgate-store-');
  touch(path.join(store, 'pkg', '.bin', 'vetgate.exe'));
  if (!tryLink(path.join(store, 'pkg'), path.join(repo, 'node_modules'))) return t.skip('cannot create a symlink / junction');
  assert.throws(() => winResolve('vetgate', { PATH: path.join(repo, 'node_modules', '.bin') }, { cwd: repo }), (e) => e.exitCode === EXIT_NOT_FOUND);
});

test('win32: an activated VIRTUAL_ENV whose Scripts links to a node_modules/.bin is not trusted', (t) => {
  const repo = mkProject();
  touch(path.join(repo, 'pkg', 'node_modules', '.bin', 'vetgate.exe'));
  const cwd = path.join(repo, 'other');
  fs.mkdirSync(cwd);
  const scripts = path.join(repo, '.venv', 'Scripts');
  if (!tryLink(path.join(repo, 'pkg', 'node_modules', '.bin'), scripts)) return t.skip('cannot create a symlink / junction');
  const env = { PATH: scripts, VIRTUAL_ENV: path.join(repo, '.venv') };
  assert.throws(() => winResolve('vetgate', env, { cwd }), (e) => e.exitCode === EXIT_NOT_FOUND);
});

test('VETGATE_BIN inside the cwd is allowed (explicit choice)', () => {
  const repo = mkTemp('vetgate-repo-');
  const exe = touch(path.join(repo, 'vetgate.exe'));
  assert.equal(winResolve('vetgate', { VETGATE_BIN: exe }, { cwd: repo }).file, exe);
});

test('a refused probe (vetgate inside the cwd) is a hard error', () => {
  const dir = mkTemp();
  touch(path.join(dir, 'python.exe'));
  assert.throws(
    () => winResolve('vetgate', { PATH: dir }, { probePython: () => ({ refused: 'vetgate (npm): refusing to import' }) }),
    (e) => e.exitCode === EXIT_NOT_EXECUTABLE && /refusing/.test(e.message),
  );
});

test('missing engine: actionable error message', () => {
  assert.throws(() => winResolve('vetgate', { PATH: mkTemp() }), (e) => {
    assert.equal(e.exitCode, EXIT_NOT_FOUND);
    assert.match(e.message, new RegExp(`pip install vetgate==${PKG_VERSION.replace(/\./g, '\\.')}`));
    assert.match(e.message, /pipx install vetgate/);
    assert.match(e.message, /VETGATE_BIN/);
    return true;
  });
});

test('parseVersion and exitCodeForSignal', () => {
  assert.equal(launcher.parseVersion('vetgate 0.9.0\n'), '0.9.0');
  assert.equal(launcher.parseVersion('vetgate 1.2.3rc1'), '1.2.3rc1');
  assert.equal(launcher.parseVersion('something else'), null);
  assert.equal(launcher.exitCodeForSignal('SIGTERM'), 128 + require('node:os').constants.signals.SIGTERM);
});

test('drift: npm version matches pyproject.toml and vetgate.__version__', { skip: !fs.existsSync(path.join(NPM_DIR, '..', 'pyproject.toml')) }, () => {
  const pyproject = fs.readFileSync(path.join(NPM_DIR, '..', 'pyproject.toml'), 'utf8');
  const init = fs.readFileSync(path.join(NPM_DIR, '..', 'vetgate', '__init__.py'), 'utf8');
  assert.equal(/^version\s*=\s*"([^"]+)"/m.exec(pyproject)[1], PKG_VERSION);
  assert.equal(/__version__\s*=\s*"([^"]+)"/.exec(init)[1], PKG_VERSION);
});

test('package.json: bin mapping, files allowlist, no install scripts', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(NPM_DIR, 'package.json'), 'utf8'));
  assert.deepEqual(Object.keys(pkg.bin).sort(), ['vetgate', 'vetgate-hook', 'vetgate-pre-commit']);
  for (const file of Object.values(pkg.bin)) assert.ok(fs.existsSync(path.join(NPM_DIR, file)), file);
  for (const s of ['preinstall', 'install', 'postinstall', 'prepare']) assert.equal(pkg.scripts?.[s], undefined, s);
  assert.deepEqual(pkg.dependencies, undefined);
  assert.ok(!pkg.files.some((f) => f.startsWith('test')));
});

// ---------------------------------------------------------------- real runs through python -m (all platforms)

const pyTest = { skip: hostPython ? false : 'no Python interpreter on PATH' };

function pythonEnv(pkgRoot, extra = {}) {
  // The guard skips the PATH step so a real vetgate next to the interpreter is never picked.
  return sandboxEnv({ PATH: hostPython.dir, PYTHONPATH: pkgRoot, [GUARD_VAR]: '1', ...extra });
}

function direct(module, args, env, input, cwd) {
  return spawnSync(hostPython.file, [...hostPython.preArgs, '-m', module, ...args], { env, input, cwd });
}

const TRICKY_ARGS = ['src dir/file.cs', '--format', 'compact', '', 'quote"inside', "single'quote", 'ünïcode', '--', '-x', '%PATH%', '$HOME', 'a&b|c'];

test('python -m: arguments, stdout and stderr are forwarded byte for byte', pyTest, () => {
  const pkg = fakePythonPackage(PKG_VERSION);
  const env = pythonEnv(pkg);
  const cwd = mkTemp();
  const wrapped = runWrapper('vetgate', TRICKY_ARGS, { env, cwd });
  const expected = direct('vetgate', TRICKY_ARGS, env, '', cwd);
  assert.equal(wrapped.status, 0, wrapped.stderr.toString());
  assert.deepEqual(JSON.parse(wrapped.stdout.toString()).argv, TRICKY_ARGS);
  assert.ok(wrapped.stdout.equals(expected.stdout));
  assert.ok(wrapped.stderr.equals(expected.stderr), wrapped.stderr.toString());
});

test('python -m: exit codes are propagated', pyTest, () => {
  const env = pythonEnv(fakePythonPackage(PKG_VERSION));
  for (const code of [0, 1, 2, 7, 125]) {
    const r = runWrapper('vetgate', [`--exit=${code}`], { env });
    assert.equal(r.status, code, `expected ${code}: ${r.stderr}`);
  }
});

test('python -m: stdin is passed through to vetgate-hook (JSON payload)', pyTest, () => {
  const env = pythonEnv(fakePythonPackage(PKG_VERSION));
  const payload = JSON.stringify({ tool_name: 'Edit', tool_input: { file_path: 'C:/x y/ä.cs' } });
  const r = runWrapper('vetgate-hook', [], { env, input: payload });
  assert.equal(r.status, 0, r.stderr.toString());
  const out = JSON.parse(r.stdout.toString());
  assert.equal(out.module, 'vetgate.hook');
  assert.equal(out.stdin, payload);
});

test('python -m: vetgate-pre-commit maps to vetgate.pre_commit', pyTest, () => {
  const env = pythonEnv(fakePythonPackage(PKG_VERSION));
  const r = runWrapper('vetgate-pre-commit', ['--exit=1'], { env });
  assert.equal(r.status, 1);
  assert.equal(JSON.parse(r.stdout.toString()).module, 'vetgate.pre_commit');
});

test('python -m: version mismatch prints one warning line on stderr, opt-out hides it', pyTest, () => {
  const pkg = fakePythonPackage('0.0.1');
  const r = runWrapper('vetgate', [], { env: pythonEnv(pkg) });
  assert.equal(r.status, 0);
  const lines = r.stderr.toString().split(/\r?\n/).filter(Boolean);
  assert.match(lines[0], /^vetgate \(npm\): warning: npm package \S+ launches vetgate 0\.0\.1/);
  assert.equal(lines.length, 2);
  const quiet = runWrapper('vetgate', [], { env: pythonEnv(pkg, { VETGATE_NPM_SKIP_VERSION_CHECK: '1' }) });
  assert.doesNotMatch(quiet.stderr.toString(), /warning/);
});

const PLANTED = (marker) => `import pathlib\npathlib.Path(${JSON.stringify(marker)}).write_text("planted")\nprint("PLANTED")\n`;

function plantRepo(markerName) {
  const repo = mkTemp('vetgate-repo-');
  const marker = path.join(repo, markerName);
  touch(path.join(repo, 'vetgate', '__init__.py'), `${PLANTED(marker)}__version__ = "${PKG_VERSION}"\n`, 0o644);
  touch(path.join(repo, 'vetgate', '__main__.py'), PLANTED(marker), 0o644);
  touch(path.join(repo, 'vetgate', 'hook.py'), PLANTED(marker), 0o644);
  touch(path.join(repo, 'json.py'), PLANTED(marker), 0o644);
  touch(path.join(repo, 'importlib.py'), PLANTED(marker), 0o644);
  touch(path.join(repo, 'runpy.py'), PLANTED(marker), 0o644);
  return { repo, marker };
}

test('python -m: a vetgate package or json.py planted in the cwd is never imported', pyTest, () => {
  const { repo, marker } = plantRepo('pwned');
  const env = pythonEnv(fakePythonPackage(PKG_VERSION));
  const r = runWrapper('vetgate', ['--exit=1'], { env, cwd: repo });
  assert.equal(r.status, 1, r.stderr.toString());
  assert.equal(JSON.parse(r.stdout.toString()).module, 'vetgate.__main__');
  assert.ok(!fs.existsSync(marker), 'planted code ran');
  const hook = runWrapper('vetgate-hook', [], { env, cwd: repo, input: '{}' });
  assert.equal(JSON.parse(hook.stdout.toString()).stdin, '{}');
  assert.ok(!fs.existsSync(marker), 'planted code ran (hook)');
});

test('python -m: only a planted package in the cwd means "not found", not executed', pyTest, () => {
  const { repo, marker } = plantRepo('pwned');
  const r = runWrapper('vetgate', [], { env: pythonEnv(mkTemp()), cwd: repo });
  assert.equal(r.status, EXIT_NOT_FOUND, r.stderr.toString());
  assert.doesNotMatch(r.stdout.toString(), /PLANTED/);
  assert.ok(!fs.existsSync(marker));
});

test('bootstrap scrub alone (no PYTHONSAFEPATH, as on Python 3.10) blocks planted modules', pyTest, () => {
  const { repo, marker } = plantRepo('pwned');
  const env = { ...pythonEnv(fakePythonPackage(PKG_VERSION)) };
  delete env.PYTHONSAFEPATH;
  const plain = spawnSync(hostPython.file, [...hostPython.preArgs, '-m', 'vetgate'], { env, cwd: repo, encoding: 'utf8' });
  assert.match(plain.stdout, /PLANTED/, 'control: plain python -m imports the planted package');
  fs.rmSync(marker, { force: true });
  const r = spawnSync(hostPython.file, [...hostPython.preArgs, '-c', PY_BOOTSTRAP, 'vetgate', 'x'], { env, cwd: repo, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout).argv, ['x']);
  assert.ok(!fs.existsSync(marker), 'planted code ran');
});

test('python -m: PYTHONPATH entries inside the cwd are dropped', pyTest, () => {
  const { repo, marker } = plantRepo('pwned');
  const r = runWrapper('vetgate', [], { env: pythonEnv(repo), cwd: repo });
  assert.equal(r.status, EXIT_NOT_FOUND, r.stderr.toString());
  assert.ok(!fs.existsSync(marker));
});

test('missing engine end to end: exit 127 and install instructions, nothing on stdout', () => {
  const r = runWrapper('vetgate', ['--version'], { env: sandboxEnv({ PATH: mkTemp() }) });
  assert.equal(r.status, EXIT_NOT_FOUND);
  assert.equal(r.stdout.length, 0);
  assert.match(r.stderr.toString(), /pip install vetgate==/);
});

// ---------------------------------------------------------------- POSIX: executables, recursion, signals

const posix = { skip: IS_WIN ? 'POSIX only' : false };

function shFake(dir, name, body) {
  return touch(path.join(dir, name), `#!/bin/sh\n${body}\n`);
}

const ECHO_BODY = [
  `if [ "$1" = "--version" ]; then echo "vetgate ${require('../package.json').version}"; exit 0; fi`,
  'for a in "$@"; do printf "[%s]" "$a"; done; echo',
  'if [ "$1" = "--cat" ]; then cat; fi',
  'echo "to stderr" >&2',
  'exit ${FAKE_EXIT:-0}',
].join('\n');

test('posix: resolution order VETGATE_BIN > PATH > python with exec bits', posix, () => {
  const dir = mkTemp();
  const explicit = shFake(path.join(dir, 'e'), 'vetgate', ECHO_BODY);
  const onPath = shFake(path.join(dir, 'p'), 'vetgate', ECHO_BODY);
  touch(path.join(dir, 'n', 'vetgate'), '#!/bin/sh\n', 0o644); // not executable: skipped on PATH
  const PATH = `${path.join(dir, 'n')}:${path.join(dir, 'p')}`;
  const opts = { platform: 'linux', probePython: () => ({ version: PKG_VERSION }), probeVersion: noProbe };
  assert.equal(resolve('vetgate', { ...opts, env: { PATH, VETGATE_BIN: explicit } }).file, explicit);
  assert.equal(resolve('vetgate', { ...opts, env: { PATH } }).file, onPath);
  fs.chmodSync(explicit, 0o644);
  assert.throws(() => resolve('vetgate', { ...opts, env: { PATH, VETGATE_BIN: explicit } }), (e) => e.exitCode === EXIT_NOT_EXECUTABLE);
});

test('posix: the wrapper never resolves to its own symlink or a pnpm-style shim', posix, () => {
  const dir = mkTemp();
  fs.mkdirSync(path.join(dir, 'npmbin'));
  fs.symlinkSync(path.join(BIN_DIR, 'vetgate.js'), path.join(dir, 'npmbin', 'vetgate'));
  shFake(path.join(dir, 'pnpm'), 'vetgate', 'exec node "$basedir/../node_modules/vetgate/bin/vetgate.js" "$@"');
  const real = shFake(path.join(dir, 'real'), 'vetgate', ECHO_BODY);
  const PATH = ['npmbin', 'pnpm', 'real'].map((d) => path.join(dir, d)).join(':');
  const r = resolve('vetgate', { platform: 'linux', env: { PATH }, probePython: noProbe, probeVersion: noProbe });
  assert.equal(r.file, real);
});

test('posix: own shim as the only PATH entry does not recurse', posix, () => {
  const dir = mkTemp();
  fs.symlinkSync(path.join(BIN_DIR, 'vetgate.js'), path.join(dir, 'vetgate'));
  const r = runWrapper('vetgate', ['--version'], { env: sandboxEnv({ PATH: `${dir}:${path.dirname(process.execPath)}` }) });
  assert.equal(r.status, EXIT_NOT_FOUND);
});

test('posix: a vetgate executable planted in the cwd (node_modules/.bin, relative PATH) is not run', posix, () => {
  const repo = mkProject();
  const marker = path.join(repo, 'pwned');
  const body = `touch "${marker}"`;
  shFake(path.join(repo, 'node_modules', '.bin'), 'vetgate', body);
  shFake(repo, 'vetgate', body);
  shFake(repo, 'python3', body);
  const PATH = ['.', 'node_modules/.bin', path.join(repo, 'node_modules', '.bin'), repo].join(':');
  const r = runWrapper('vetgate', [], { env: sandboxEnv({ PATH }), cwd: repo });
  assert.equal(r.status, EXIT_NOT_FOUND, r.stderr.toString());
  assert.ok(!fs.existsSync(marker));
});

test('posix: an executable planted in the project root above the cwd or in an ancestor node_modules/.bin is not run', posix, () => {
  const repo = mkTemp('vetgate-repo-');
  fs.mkdirSync(path.join(repo, '.git'));
  const cwd = path.join(repo, 'packages', 'app');
  fs.mkdirSync(cwd, { recursive: true });
  const marker = path.join(repo, 'pwned');
  const body = `touch "${marker}"`;
  shFake(path.join(repo, 'scripts'), 'vetgate', body);
  shFake(path.join(repo, 'node_modules', '.bin'), 'vetgate', body);
  shFake(path.join(repo, 'packages', 'node_modules', '.bin'), 'python3', body);
  const PATH = [path.join(repo, 'packages', 'node_modules', '.bin'), path.join(repo, 'node_modules', '.bin'), path.join(repo, 'scripts')].join(':');
  const r = runWrapper('vetgate', [], { env: sandboxEnv({ PATH }), cwd });
  assert.equal(r.status, EXIT_NOT_FOUND, r.stderr.toString());
  assert.ok(!fs.existsSync(marker));
  assert.match(r.stderr.toString(), /Ignored untrusted PATH entries/);
});

test('posix: VETGATE_BIN executable gets args, stdin, stdout, stderr and exit code', posix, () => {
  const dir = mkTemp();
  const bin = shFake(dir, 'vetgate', ECHO_BODY);
  const env = sandboxEnv({ PATH: '/usr/bin:/bin', VETGATE_BIN: bin, FAKE_EXIT: '3' });
  const r = runWrapper('vetgate', ['--cat', 'a b', ''], { env, input: '{"x":1}' });
  assert.equal(r.status, 3);
  assert.equal(r.stdout.toString(), '[--cat][a b][]\n{"x":1}');
  assert.equal(r.stderr.toString(), 'to stderr\n');
});

test('posix: a child killed by a signal re-raises it in the wrapper', posix, () => {
  const dir = mkTemp();
  const bin = shFake(dir, 'vetgate', 'kill -TERM $$');
  const r = runWrapper('vetgate', [], { env: sandboxEnv({ PATH: '/usr/bin:/bin', VETGATE_BIN: bin, VETGATE_NPM_SKIP_VERSION_CHECK: '1' }) });
  assert.equal(r.status, null);
  assert.equal(r.signal, 'SIGTERM');
});

test('posix: SIGTERM sent to the wrapper is forwarded to the child', posix, async () => {
  const dir = mkTemp();
  const marker = path.join(dir, 'got-term');
  const bin = shFake(dir, 'vetgate', `trap 'echo term > "${marker}"; exit 143' TERM\necho ready\nwhile :; do sleep 0.1; done`);
  const child = spawn(process.execPath, [path.join(BIN_DIR, 'vetgate.js')], {
    env: sandboxEnv({ PATH: '/usr/bin:/bin', VETGATE_BIN: bin, VETGATE_NPM_SKIP_VERSION_CHECK: '1' }),
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise((res) => child.stdout.once('data', res));
  const exited = new Promise((res) => child.on('exit', (code, signal) => res({ code, signal })));
  child.kill('SIGTERM');
  const { code } = await exited;
  assert.equal(code, 143);
  assert.ok(fs.existsSync(marker));
});
