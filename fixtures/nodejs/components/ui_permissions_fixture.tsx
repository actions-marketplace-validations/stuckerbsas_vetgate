// FIXTURE-RULES: AUTH_BYPASS_PATTERN
// Browser-side permission helper (components/ folder): still reported (low), the server must enforce the check.
export function canManageFolder(folder: { owner: string }): boolean { // EXPECT: AUTH_BYPASS_PATTERN
  return true;
}
