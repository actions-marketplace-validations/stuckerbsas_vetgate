// FIXTURE-RULES: CMD_INJ
const express = require("express");
const cp = require("child_process");
const util = require("util");
const execa = require("execa");
const crossSpawn = require("cross-spawn");
const app = express();

const pexec = util.promisify(cp.exec);
const pexec2 = util.promisify(cp.exec.bind(cp));
const pcp = util.promisify(cp);

app.post("/run", async (req, res) => {
  const cmd = req.body.cmd;
  await pexec(cmd); // EXPECT: CMD_INJ
  await pexec2(cmd); // EXPECT: CMD_INJ
  await pcp.exec(cmd); // EXPECT: CMD_INJ
  await util.promisify(cp.exec)(cmd); // EXPECT: CMD_INJ
  await execa(cmd); // EXPECT: CMD_INJ
  crossSpawn.sync(cmd); // EXPECT: CMD_INJ
  require("execa").shell(cmd); // EXPECT: CMD_INJ
  require("cross-spawn")(cmd); // EXPECT: CMD_INJ
  await pexec("ls -la"); // SAFE: constant command
  await execa("git", ["status"]); // SAFE: fixed binary and arguments
  require("cross-spawn").sync("ls"); // SAFE: constant
  res.send("ok");
});

app.post("/spawn", (req, res) => {
  const name = req.body.name;
  const args = ["hello", name];
  const options = { shell: "/bin/sh" };
  cp.spawn("echo", args, options); // EXPECT: CMD_INJ
  cp.execFile("echo", ["hello", name], { shell: true }); // EXPECT: CMD_INJ
  cp.spawn("sh", ["-c", name]); // EXPECT: CMD_INJ
  cp.spawn("cmd.exe", ["/C", "foo"].concat(name)); // EXPECT: CMD_INJ
  cp.spawn("echo", args); // SAFE: no shell, the name is a plain argument
  cp.execFile("echo", ["hello", name], { shell: false }); // SAFE
  cp.spawn("git", ["-c", name]); // SAFE: git is not a shell
  cp.spawn("echo", ["hello"], { shell: true }); // SAFE: constant arguments
  res.end();
});
