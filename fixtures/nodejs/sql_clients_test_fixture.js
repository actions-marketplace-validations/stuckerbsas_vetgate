// FIXTURE-RULES: SQL_INJ
const express = require("express");
const { graphql } = require("@octokit/graphql");
const { AthenaClient, StartQueryExecutionCommand } = require("@aws-sdk/client-athena");
const app = express();
const athena = new AthenaClient({});

app.get("/repo/:name", async (req, res) => {
  const name = req.params.name;
  await graphql(`query { repository(owner: "o", name: "${name}") { id } }`); // EXPECT: SQL_INJ
  await graphql(`query { viewer { login } }`); // SAFE: constant query
  await graphql("query($n: String!) { repository(name: $n) { id } }", { n: name }); // SAFE: variables
  await athena.send(new StartQueryExecutionCommand({
    QueryString: "SELECT * FROM logs WHERE user = '" + req.query.user + "'", // EXPECT: SQL_INJ
  }));
  await athena.send(new StartQueryExecutionCommand({
    QueryString: "SELECT count(*) FROM logs", // SAFE: constant
  }));
  res.end();
});
