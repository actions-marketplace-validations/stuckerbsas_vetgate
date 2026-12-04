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
