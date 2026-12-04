// FIXTURE-RULES: AUTH_BYPASS_PATTERN
// In a components/ folder but handles a request (_req): server code, stays high.
export function isAuthorized(_req: { body: unknown }): boolean { // EXPECT: AUTH_BYPASS_PATTERN
  return true;
}
export function handler(_req: { body: unknown }, _res: { json: (x: unknown) => void }) {
  if (isAuthorized(_req)) _res.json(_req.body);
}
