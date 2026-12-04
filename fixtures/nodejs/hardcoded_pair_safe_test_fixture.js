// FIXTURE-RULES: HARDCODED_SECRET
function fromEnv() {
  const user = "svc-reporting"; // SAFE: no literal password anywhere in this file
  const pass = process.env.REPORT_PASSWORD;
  return `${user}:${pass}`;
}
