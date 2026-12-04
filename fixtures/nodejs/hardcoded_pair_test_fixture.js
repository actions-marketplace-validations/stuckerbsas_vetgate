// FIXTURE-RULES: HARDCODED_SECRET
const base64 = require("base-64");

function pairLiteral() {
  const USER = "svc-reporting"; // EXPECT: HARDCODED_SECRET
  const PASS = "k3ep-0ut-9f2a"; // EXPECT: HARDCODED_SECRET
  return base64.encode(`${USER}:${PASS}`);
}

function basicHeader(headers) {
  headers.append("Authorization", `Basic svcuser:Zq81-mortar`); // EXPECT: HARDCODED_SECRET
  headers.append("Authorization", `Basic svcuser:xxxxxxxxxxxx`); // SAFE: placeholder
  headers.append("Authorization", `Basic ${process.env.TOKEN}`); // SAFE: from env
}
