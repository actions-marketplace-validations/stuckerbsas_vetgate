// FIXTURE-RULES: CMD_INJ
// Round-2 variants: module-level state, closures, singletons, event emitters, static members, getters/setters.
const express = require('express');
const { exec } = require('child_process');
const { EventEmitter } = require('events');
const app = express();

// ---- module-level containers and variables written by one handler, read by another
const queue = [];
let current = null;
const registry = {};
const bus = new EventEmitter();
app.post('/enqueue', (req, res) => { queue.push(req.body.cmd); res.end(); });
app.post('/drain', (req, res) => { for (const c of queue) exec(c); res.end(); }); // EXPECT: CMD_INJ
app.post('/set', (req, res) => { current = req.body.cmd; res.end(); });
app.post('/run-current', (req, res) => { exec(current); res.end(); }); // EXPECT: CMD_INJ
app.post('/reg', (req, res) => { registry[req.body.name] = req.body.cmd; res.end(); });
app.post('/reg-run', (req, res) => { exec(registry.job); res.end(); }); // EXPECT: CMD_INJ
const fixed = ['uptime', 'date'];
const fixedQueue = [];
fixedQueue.push(...fixed);
app.post('/fixed-run', (req, res) => { for (const c of fixedQueue) exec(c); res.end(); });

// ---- closures / factories
function makeRunner(prefix) { return (arg) => exec(prefix + arg); } // EXPECT: CMD_INJ
const runLs = makeRunner('ls ');
app.get('/ls', (req, res) => { runLs(req.query.dir); res.end(); });
function makeFixed() { const c = 'uptime'; return () => exec(c); }
const runUp = makeFixed();
app.get('/up', (req, res) => { runUp(); res.end(); });

// ---- event emitter
bus.on('job', (cmd) => { exec(cmd); }); // EXPECT: CMD_INJ
app.post('/emit', (req, res) => { bus.emit('job', req.body.cmd); res.end(); });
bus.on('tick', () => { exec('date'); });

// ---- singleton with static members, getters and setters
class Settings {
  static #inst = null;
  static get() { return Settings.#inst || (Settings.#inst = new Settings()); }
  #cmd = 'uptime';
  get cmd() { return this.#cmd; }
  set cmd(v) { this.#cmd = v; }
}
app.post('/cfg', (req, res) => { Settings.get().cmd = req.body.cmd; res.end(); });
app.get('/cfg-run', (req, res) => { exec(Settings.get().cmd); res.end(); }); // EXPECT: CMD_INJ

// ---- parameter reaches sink two helpers down, through an object
function stage1(job) { return stage2({ run: job.cmd }); }
function stage2(spec) { return stage3(spec.run); }
function stage3(c) { exec(c); } // EXPECT: CMD_INJ
app.post('/stages', (req, res) => { stage1({ cmd: req.body.cmd }); res.end(); });
function stageSafe(job) { return stageSafe2({ run: job.label }); }
function stageSafe2(spec) { return stageSafe3('echo'); }
function stageSafe3(c) { exec(c); }
app.post('/stages-safe', (req, res) => { stageSafe({ label: req.body.label }); res.end(); });

// ---- two emitters sharing an event name: the safe one never receives request data
const bus2 = new EventEmitter();
const internal = new EventEmitter();
bus2.on('msg', (cmd) => { exec(cmd); }); // EXPECT: CMD_INJ
app.post('/emit2', (req, res) => { bus2.emit('msg', req.body.cmd); res.end(); });
internal.on('msg', (cmd) => { exec(cmd); });
internal.emit('msg', 'date');
