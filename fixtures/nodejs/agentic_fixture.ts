// FIXTURE-RULES: AUTH_BYPASS_PATTERN, BROAD_CATCH_SILENT_RETURN, NOT_IMPLEMENTED_STUB, GATE_BYPASS
import jwt from "jsonwebtoken";

// ---- AUTH_BYPASS_PATTERN: vulnerable
export function verifyToken(token: string): boolean { // EXPECT: AUTH_BYPASS_PATTERN
  return true;
}

export const checkPermission = (user: User, action: string) => true; // EXPECT: AUTH_BYPASS_PATTERN

export class JwtGuard {
  canActivate(context: ExecutionContext): boolean { // EXPECT: AUTH_BYPASS_PATTERN
    return true;
  }
}

export function requireAuth(req, res, next) {
  if (process.env.NODE_ENV !== "production") return next(); // EXPECT: AUTH_BYPASS_PATTERN
  const token = req.headers.authorization;
  jwt.verify(token, process.env.JWT_SECRET);
  next();
}

export function handler(req, res, next) {
  if (process.env.SKIP_AUTH) { // EXPECT: AUTH_BYPASS_PATTERN
    return next();
  }
  next();
}

// ---- AUTH_BYPASS_PATTERN: safe
export function verifySignature(payload: string, sig: string): boolean {
  return timingSafeEqual(hmac(payload), sig);
}

export class AdminUser {
  isAdmin(): boolean {
    return true; // no input: a role object, not a check
  }
}

export class AllowAllAuthorizer {
  checkAccess(user: User): boolean {
    return true;
  }
}

export class RateLimitMiddleware {
  use(req, res, next) {
    if (process.env.NODE_ENV !== "production") return next();
    limiter.consume(req.ip);
    next();
  }
}

export class LeaveGuard {
  canDeactivate(component: Editor): boolean {
    return true;
  }
}

export function loadConfig() {
  if (process.env.NODE_ENV !== "production") return next();
}

// ---- BROAD_CATCH_SILENT_RETURN
export async function isAuthorized(req): Promise<boolean> {
  try {
    return await policy.evaluate(req.user);
  } catch (e) { // EXPECT: BROAD_CATCH_SILENT_RETURN
    return true;
  }
}

export function readSettings() {
  try {
    return JSON.parse(fs.readFileSync("settings.json", "utf8"));
  } catch (err) { // EXPECT: BROAD_CATCH_SILENT_RETURN
    return null;
  }
}

export function parseCount(s: string) {
  try {
    return parseInt(s, 10);
  } catch (err) {
    // empty input means zero
    return 0;
  }
}

export function loadUsers() {
  try {
    return db.users.findMany();
  } catch (err) {
    logger.error(err);
    return [];
  }
}

// ---- NOT_IMPLEMENTED_STUB
export function sendInvoice(orderId: string) {
  throw new Error("Not implemented"); // EXPECT: NOT_IMPLEMENTED_STUB
}

export function refundOrder(orderId: string) { // EXPECT: NOT_IMPLEMENTED_STUB
  // TODO: implement refunds
}

export function noop() {}

export function fail(message: string) {
  throw new Error(message);
}

// ---- GATE_BYPASS
// @ts-ignore // EXPECT: GATE_BYPASS
const total: number = computeTotal("x");
/* eslint-disable */ // EXPECT: GATE_BYPASS
// eslint-disable-next-line no-console
console.log(total);
execSync("git commit --no-verify -m wip"); // EXPECT: GATE_BYPASS
const label = "use --no-verify only in emergencies"; // EXPECT: GATE_BYPASS

// @ts-ignore -- upstream typings lack this overload
const reasoned = legacyApi.call();
// @ts-ignore: vendor bug, see issue tracker
const reasoned2 = legacyApi.call();
// @ts-ignore // EXPECT: GATE_BYPASS
const bare = legacyApi.call();
