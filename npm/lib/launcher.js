'use strict';

// Thin launcher for the Python vetgate engine. It only finds an executable and forwards
// arguments, stdio, exit codes and signals; no analysis logic lives here.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const PKG_VERSION = require('../package.json').version;

const COMMANDS = {
  vetgate: { module: 'vetgate', envVar: 'VETGATE_BIN' },
  'vetgate-hook': { module: 'vetgate.hook', envVar: 'VETGATE_HOOK_BIN' },
  'vetgate-pre-commit': { module: 'vetgate.pre_commit', envVar: 'VETGATE_PRE_COMMIT_BIN' },
};

// Set in the child environment; a nested launcher (another copy of this wrapper found on PATH)
// then skips the PATH step instead of calling itself again.
const GUARD_VAR = 'VETGATE_NPM_LAUNCHER';
const PROBE_TIMEOUT_MS = 15000;
const EXIT_NOT_FOUND = 127;
const EXIT_NOT_EXECUTABLE = 126;
const OWN_BIN_DIR = path.resolve(__dirname, '..', 'bin');

class LauncherError extends Error {
  constructor(message, exitCode) {
    super(message);
    this.exitCode = exitCode;
  }
}

function getEnv(env, name, platform) {
  if (platform !== 'win32') return env[name];
  const key = Object.keys(env).find((k) => k.toUpperCase() === name.toUpperCase());
  return key === undefined ? undefined : env[key];
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

function isExecutable(p, platform) {
  if (!isFile(p)) return false;
  if (platform === 'win32') return true;
  try {
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function realpathOrSelf(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

function ownBinFiles() {
  return Object.keys(COMMANDS).map((c) => realpathOrSelf(path.join(OWN_BIN_DIR, `${c}.js`)));
}

// True when the file is this wrapper (symlink from npm) or a script shim that points to it (pnpm / yarn).
function isOwnShim(file) {
  const real = realpathOrSelf(file);
  if (ownBinFiles().includes(real)) return true;
  try {
    const fd = fs.openSync(file, 'r');
    const buf = Buffer.alloc(4096);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    fs.closeSync(fd);
    const head = buf.subarray(0, n).toString('latin1');
    return /vetgate[\\/]bin[\\/]vetgate[\w-]*\.js/.test(head);
  } catch {
    return false;
  }
}

function normPath(p, platform) {
  const real = realpathOrSelf(p);
  return platform === 'win32' ? real.toLowerCase() : real;
}

function isInside(child, root, platform) {
  const rel = path.relative(normPath(root, platform), normPath(child, platform));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

// The current directory is usually the repo being scanned and is untrusted, except the home
// directory and a filesystem root (a fresh terminal; nothing is scanned "from" there by default).
function cwdIsUntrusted(cwd, platform) {
  const real = normPath(cwd, platform);
  return real !== normPath(os.homedir(), platform) && path.dirname(real) !== real;
}

// PATH directories that may hold executables. Relative entries are always skipped; entries inside an
// untrusted cwd (e.g. a planted node_modules/.bin) are skipped too, except the bin / Scripts directory
// of the activated virtualenv (VIRTUAL_ENV).
function trustedPathDirs(ctx) {
  const { env, platform, cwd } = ctx;
  const pathValue = getEnv(env, 'PATH', platform) || '';
  const delimiter = platform === 'win32' ? ';' : ':';
  const venv = getEnv(env, 'VIRTUAL_ENV', platform);
  const venvBin = venv && path.isAbsolute(venv) ? path.join(venv, platform === 'win32' ? 'Scripts' : 'bin') : null;
  const dirs = [];
  for (const raw of pathValue.split(delimiter)) {
    const dir = raw.replace(/^"(.*)"$/, '$1');
    if (!dir || !path.isAbsolute(dir)) continue;
    const isVenvBin = venvBin !== null && normPath(dir, platform) === normPath(venvBin, platform);
    if (!isVenvBin && cwdIsUntrusted(cwd, platform) && isInside(dir, cwd, platform)) {
      ctx.skipped.push(dir);
      continue;
    }
    dirs.push(dir);
  }
  return dirs;
}

// Own PATH search so every candidate is spawned by absolute path (Windows would otherwise search
// the current directory first). On Windows only `.exe` is accepted: pip console scripts are `.exe`,
// npm shims are `.cmd` / `.ps1`.
function findAllOnPath(name, ctx) {
  const found = [];
  const fileName = ctx.platform === 'win32' ? `${name}.exe` : name;
  for (const dir of trustedPathDirs(ctx)) {
    const candidate = path.join(dir, fileName);
    if (isExecutable(candidate, ctx.platform) && !found.includes(candidate)) found.push(candidate);
  }
  return found;
}

function findOnPath(name, ctx) {
  return findAllOnPath(name, ctx)[0] || null;
}

function parseVersion(text) {
  const m = /vetgate\s+v?(\d+\.\d+\.\d+[^\s]*)/.exec(String(text || ''));
  return m ? m[1] : null;
}

// Python prelude shared by the probe and the launch bootstrap. `python -m` / `-c` put the current
// directory (the scanned, untrusted repo) first on sys.path, so a planted `vetgate/` or `json.py`
// would run. PYTHONSAFEPATH=1 stops that on 3.11+; this prelude also covers 3.10: it drops '' and
// relative entries and entries inside the cwd (unless inside the interpreter's own prefix, e.g. an
// in-repo .venv), then refuses a `vetgate` package that still resolves inside the cwd.
// Only `os` and `sys` (already loaded at interpreter start) are imported before the scrub.
const PY_PRELUDE = `import os, sys
def _vg_real(p):
    return os.path.normcase(os.path.realpath(p))
def _vg_inside(p, root):
    p, root = _vg_real(p), _vg_real(root)
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)
_vg_cwd = os.getcwd()
_vg_open = _vg_real(_vg_cwd) == _vg_real(os.path.expanduser("~")) or os.path.dirname(_vg_real(_vg_cwd)) == _vg_real(_vg_cwd)
_vg_prefixes = {sys.prefix, sys.base_prefix, sys.exec_prefix}
def _vg_trusted(p):
    return _vg_open or any(_vg_inside(p, x) for x in _vg_prefixes)
sys.path[:] = [p for p in sys.path if p and os.path.isabs(p) and _vg_real(p) != _vg_real(_vg_cwd) and (not _vg_inside(p, _vg_cwd) or _vg_trusted(p))]
import importlib.util
def _vg_find(name):
    try:
        return importlib.util.find_spec(name)
    except (ImportError, ValueError):
        return None
_vg_spec = _vg_find("vetgate")
if _vg_spec is not None and _vg_spec.origin and _vg_inside(_vg_spec.origin, _vg_cwd) and not _vg_trusted(_vg_spec.origin):
    sys.stderr.write("vetgate (npm): refusing to import vetgate from the current directory: %s\\n" % _vg_spec.origin)
    sys.exit(${EXIT_NOT_EXECUTABLE})
`;

const PY_PROBE = `${PY_PRELUDE}
if _vg_spec is None or _vg_find(sys.argv[1]) is None:
    sys.exit(3)
import vetgate
sys.stdout.write(getattr(vetgate, "__version__", ""))
`;

// Launch: `python -c PY_BOOTSTRAP <module> <args...>` behaves like `python -m <module> <args...>`.
const PY_BOOTSTRAP = `${PY_PRELUDE}
if _vg_spec is None:
    sys.stderr.write("vetgate (npm): the vetgate module is not importable\\n")
    sys.exit(${EXIT_NOT_FOUND})
_vg_module = sys.argv[1]
sys.argv = [sys.argv[0]] + sys.argv[2:]
import runpy
runpy.run_module(_vg_module, run_name="__main__", alter_sys=True)
`;

function safePythonEnv(env) {
  return { ...env, PYTHONSAFEPATH: '1' };
}

function defaultProbePython(file, preArgs, module, env) {
  const r = spawnSync(file, [...preArgs, '-c', PY_PROBE, module], {
    env: safePythonEnv(env),
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: PROBE_TIMEOUT_MS,
    encoding: 'utf8',
    windowsHide: true,
  });
  if (r.error) return null;
  if (r.status === EXIT_NOT_EXECUTABLE) return { refused: r.stderr.trim() };
  if (r.status !== 0) return null;
  return { version: r.stdout.trim() || null };
}

function defaultProbeVersion(file, env) {
  const r = spawnSync(file, ['--version'], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: PROBE_TIMEOUT_MS,
    encoding: 'utf8',
    windowsHide: true,
  });
  if (r.error || r.status !== 0) return null;
  return parseVersion(`${r.stdout}\n${r.stderr}`);
}

function pythonCandidates(platform) {
  return platform === 'win32'
    ? [['python', []], ['py', ['-3']], ['python3', []]]
    : [['python3', []], ['python', []]];
}

function checkExplicit(file, varName, platform) {
  if (!isFile(file)) {
    throw new LauncherError(
      `vetgate (npm): ${varName}=${file} does not exist or is not a file.\n` +
        `Point ${varName} at the vetgate executable (e.g. the one from \`pip install vetgate\`) or unset it.`,
      EXIT_NOT_FOUND,
    );
  }
  if (platform === 'win32' && /\.(cmd|bat|ps1)$/i.test(file)) {
    throw new LauncherError(
      `vetgate (npm): ${varName}=${file} is a script shim; on Windows it must point to an .exe ` +
        '(pip installs vetgate.exe in the Python Scripts directory).',
      EXIT_NOT_EXECUTABLE,
    );
  }
  if (!isExecutable(file, platform)) {
    throw new LauncherError(
      `vetgate (npm): ${varName}=${file} is not executable (try \`chmod +x ${file}\`).`,
      EXIT_NOT_EXECUTABLE,
    );
  }
}

function explicitBinary(command, env, platform) {
  const spec = COMMANDS[command];
  const own = getEnv(env, spec.envVar, platform);
  if (own) return { file: own, varName: spec.envVar };
  if (command === 'vetgate') return null;
  // vetgate-hook / vetgate-pre-commit default to the sibling of VETGATE_BIN (same Scripts / bin dir).
  const main = getEnv(env, 'VETGATE_BIN', platform);
  if (!main) return null;
  const ext = platform === 'win32' ? path.extname(main) : '';
  return { file: path.join(path.dirname(main), command + ext), varName: `VETGATE_BIN (sibling ${command})` };
}

function truthy(value) {
  return value !== undefined && value !== '' && value !== '0' && value.toLowerCase() !== 'false';
}

/**
 * Resolve how to run `command`. Order:
 * 1. VETGATE_BIN / VETGATE_HOOK_BIN / VETGATE_PRE_COMMIT_BIN (hard error when invalid, no fallthrough)
 * 2. the console script on PATH (skipping this wrapper's own shims)
 * 3. `python -m <module>` when the module is importable (`python`, `py -3`, `python3` on Windows; `python3`, `python` on POSIX)
 * 4. opt-in (VETGATE_NPM_EPHEMERAL=1): `pipx run --spec vetgate==<version>`, then `uvx --from vetgate==<version>`
 * Returns { file, args, source, version } where version is null when unknown or not checked.
 */
function resolve(command, options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const probePython = options.probePython || defaultProbePython;
  const probeVersion = options.probeVersion || defaultProbeVersion;
  const ctx = { env, platform, cwd: options.cwd || process.cwd(), skipped: [] };
  const spec = COMMANDS[command];
  if (!spec) throw new LauncherError(`vetgate (npm): unknown command ${command}`, EXIT_NOT_FOUND);

  const explicit = explicitBinary(command, env, platform);
  if (explicit) {
    checkExplicit(explicit.file, explicit.varName, platform);
    return { file: explicit.file, args: [], source: explicit.varName, version: versionOf(command, explicit.file) };
  }

  if (!getEnv(env, GUARD_VAR, platform)) {
    for (const candidate of findAllOnPath(command, ctx)) {
      if (isOwnShim(candidate)) continue;
      return { file: candidate, args: [], source: 'PATH', version: versionOf(command, candidate) };
    }
  }

  for (const [name, preArgs] of pythonCandidates(platform)) {
    const file = findOnPath(name, ctx);
    if (!file) continue;
    const probe = probePython(file, preArgs, spec.module, env);
    if (probe && probe.refused) throw new LauncherError(probe.refused, EXIT_NOT_EXECUTABLE);
    if (probe) {
      return {
        file,
        args: [...preArgs, '-c', PY_BOOTSTRAP, spec.module],
        source: [name, ...preArgs, '-m', spec.module].join(' '),
        version: probe.version,
      };
    }
  }

  if (truthy(getEnv(env, 'VETGATE_NPM_EPHEMERAL', platform))) {
    const pin = `vetgate==${PKG_VERSION}`;
    const pipx = findOnPath('pipx', ctx);
    if (pipx) return { file: pipx, args: ['run', '--spec', pin, command], source: 'pipx', version: null };
    const uvx = findOnPath('uvx', ctx);
    if (uvx) return { file: uvx, args: ['--from', pin, command], source: 'uvx', version: null };
  }

  throw new LauncherError(notFoundMessage(command, [...new Set(ctx.skipped)]), EXIT_NOT_FOUND);

  function versionOf(cmd, file) {
    // Only `vetgate` answers --version; the hook reads stdin and must not be probed.
    if (cmd !== 'vetgate' || truthy(getEnv(env, 'VETGATE_NPM_SKIP_VERSION_CHECK', platform))) return null;
    return probeVersion(file, env);
  }
}

function notFoundMessage(command, skippedDirs = []) {
  const skipped = skippedDirs.length
    ? [
        'Ignored PATH entries inside the current directory (untrusted repo): ' + skippedDirs.join(', '),
        'Run from another directory or set VETGATE_BIN to use one of them.',
      ]
    : [];
  return [
    `vetgate (npm): could not find the vetgate Python engine for \`${command}\`.`,
    'This npm package is a launcher; install the engine (Python 3.10+) with one of:',
    `  pip install vetgate==${PKG_VERSION}`,
    `  pipx install vetgate==${PKG_VERSION}`,
    'Searched: VETGATE_BIN, the PATH, then `python -m vetgate` ' +
      '(`python` / `py -3` on Windows, `python3` / `python` elsewhere).',
    'Or set VETGATE_BIN to the vetgate executable, or VETGATE_NPM_EPHEMERAL=1 to use `pipx run` / `uvx`.',
    ...skipped,
  ].join('\n');
}

function exitCodeForSignal(signal) {
  const n = os.constants.signals[signal];
  return n ? 128 + n : 1;
}

const FORWARDED_SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK'];

function run(command, argv, options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  let target;
  try {
    target = resolve(command, { ...options, env, platform });
  } catch (e) {
    if (!(e instanceof LauncherError)) throw e;
    process.stderr.write(`${e.message}\n`);
    process.exitCode = e.exitCode;
    return;
  }
  const skipCheck = truthy(getEnv(env, 'VETGATE_NPM_SKIP_VERSION_CHECK', platform));
  if (target.version && target.version !== PKG_VERSION && !skipCheck) {
    process.stderr.write(
      `vetgate (npm): warning: npm package ${PKG_VERSION} launches vetgate ${target.version} ` +
        `(${target.source}); run \`pip install vetgate==${PKG_VERSION}\` to match ` +
        '(VETGATE_NPM_SKIP_VERSION_CHECK=1 hides this).\n',
    );
  }

  const child = spawn(target.file, [...target.args, ...argv], {
    stdio: 'inherit',
    env: { ...safePythonEnv(env), [GUARD_VAR]: '1' },
    windowsHide: false,
  });

  const handlers = {};
  for (const sig of FORWARDED_SIGNALS) {
    handlers[sig] = () => {
      if (platform === 'win32' && (sig === 'SIGINT' || sig === 'SIGBREAK')) return;
      try {
        child.kill(sig);
      } catch {
        // child already gone
      }
    };
    try {
      process.on(sig, handlers[sig]);
    } catch {
      delete handlers[sig]; // signal not supported on this platform
    }
  }
  const removeHandlers = () => {
    for (const [sig, h] of Object.entries(handlers)) process.removeListener(sig, h);
  };

  child.on('error', (err) => {
    removeHandlers();
    const notFound = err.code === 'ENOENT';
    process.stderr.write(
      `vetgate (npm): failed to start ${target.file} (${target.source}): ${err.message}\n` +
        (notFound ? `${notFoundMessage(command)}\n` : ''),
    );
    process.exitCode = notFound ? EXIT_NOT_FOUND : EXIT_NOT_EXECUTABLE;
  });

  child.on('exit', (code, signal) => {
    removeHandlers();
    if (signal) {
      process.exitCode = exitCodeForSignal(signal);
      try {
        process.kill(process.pid, signal);
      } catch {
        process.exit(exitCodeForSignal(signal));
      }
      return;
    }
    process.exitCode = code === null ? 1 : code;
  });
}

module.exports = {
  COMMANDS,
  GUARD_VAR,
  EXIT_NOT_FOUND,
  EXIT_NOT_EXECUTABLE,
  PKG_VERSION,
  PY_BOOTSTRAP,
  LauncherError,
  resolve,
  run,
  parseVersion,
  exitCodeForSignal,
  notFoundMessage,
};
