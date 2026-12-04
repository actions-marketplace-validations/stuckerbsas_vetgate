// FIXTURE-RULES: AUTH_BYPASS_PATTERN
// .tsx outside a client folder can be server code (Next.js / Remix): stays high.
export function canEditPost(post: { owner: string }): boolean { // EXPECT: AUTH_BYPASS_PATTERN
  return true;
}
