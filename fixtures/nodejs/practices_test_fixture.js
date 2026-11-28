// FIXTURE-RULES: DEBUG_CONSOLE_OUTPUT, SYNC_IO_IN_HANDLER, PROMISE_WITHOUT_CATCH, PROCESS_EXIT_IN_HANDLER, DEPRECATED_BUFFER_CTOR, ASYNC_PROMISE_EXECUTOR, EMPTY_CATCH_BLOCK, SECURITY_BYPASS_TODO
const fs = require("fs");

app.get("/report", (req, res) => {
  console.log("got request", req.path); // EXPECT: DEBUG_CONSOLE_OUTPUT
  const tpl = fs.readFileSync("tpl.html", "utf8"); // EXPECT: SYNC_IO_IN_HANDLER
  sendMail(req.body).then(() => null); // EXPECT: PROMISE_WITHOUT_CATCH
  if (req.query.stop) process.exit(1); // EXPECT: PROCESS_EXIT_IN_HANDLER
  res.send(tpl);
});

const buf = new Buffer(10); // EXPECT: DEPRECATED_BUFFER_CTOR
const p = new Promise(async (resolve) => resolve(1)); // EXPECT: ASYNC_PROMISE_EXECUTOR

function load() {
  try {
    return JSON.parse(fs.readFileSync("x.json", "utf8")); // SAFE: not in a handler
  } catch (e) {} // EXPECT: EMPTY_CATCH_BLOCK
}

// TODO: re-enable auth middleware before release // EXPECT: SECURITY_BYPASS_TODO

// SAFE variants
const cfg = fs.readFileSync("config.json"); // startup, not a handler
fetchData().then(() => null).catch(() => null);
const b = Buffer.from("abc");
try { load(); } catch (e) { /* optional file */ }
