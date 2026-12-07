// FIXTURE-RULES: HARDCODED_SECRET, CERT_VALIDATION_DISABLED, CORS_PERMISSIVE, JWT_VALIDATION_DISABLED, INSECURE_RANDOM, WEAK_CRYPTO, LOG_SENSITIVE_DATA, INSECURE_COOKIE
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const session = require("express-session");
const https = require("https");

// ---------------- HARDCODED_SECRET
const JWT_SECRET = "f3a9c27d1e84b6b0a5d2"; // EXPECT: HARDCODED_SECRET
const db = { url: "postgres://app:Fake-Pass-9127@db.internal:5432/app" }; // EXPECT: HARDCODED_SECRET
const token = jwt.sign({ sub: 1 }, "my-hardcoded-signing-key"); // EXPECT: HARDCODED_SECRET
app.use(session({ secret: process.env.SESSION_SECRET, resave: false })); // SAFE: env
const cfg = { apiKey: "", password: "<set via env>", clientSecret: process.env.CLIENT_SECRET }; // SAFE

// ---------------- CERT_VALIDATION_DISABLED
const agent = new https.Agent({ rejectUnauthorized: false }); // EXPECT: CERT_VALIDATION_DISABLED
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // EXPECT: CERT_VALIDATION_DISABLED

// ---------------- CORS_PERMISSIVE
app.use(cors({ origin: true, credentials: true })); // EXPECT: CORS_PERMISSIVE
app.use(cors({ origin: ["https://app.example.com"], credentials: true })); // SAFE
app.use(cors({ origin: "*" })); // SAFE: no credentials

// ---------------- JWT_VALIDATION_DISABLED
function check(t) {
  return jwt.verify(t, process.env.JWT_KEY, { algorithms: ["HS256", "none"] }); // EXPECT: JWT_VALIDATION_DISABLED
}
function checkOk(t) {
  return jwt.verify(t, process.env.JWT_KEY, { algorithms: ["HS256"] });
}

// ---------------- INSECURE_RANDOM
function makeResetToken() {
  return Math.random().toString(36).slice(2); // EXPECT: INSECURE_RANDOM
}
function makeSafeToken() {
  return crypto.randomBytes(32).toString("hex");
}
const jitterMs = Math.random() * 100; // SAFE: jitter

// ---------------- WEAK_CRYPTO
function hashPassword(pw) {
  return crypto.createHash("md5").update(pw).digest("hex"); // EXPECT: WEAK_CRYPTO
}
function etagFor(body) {
  return crypto.createHash("md5").update(body).digest("hex"); // SAFE: etag
}

// ---------------- LOG_SENSITIVE_DATA
function login(user, password) {
  console.log("login", user.email, password); // EXPECT: LOG_SENSITIVE_DATA
  logger.info({ email: user.email, tokenType: "bearer" }); // SAFE
  const sample_password = "123";
  console.log(sample_password); // SAFE: fixed literal
  const stored_password = bcrypt.hashSync(password, 10);
  console.log(stored_password); // SAFE: hash of the secret
  console.log(user.encryptedPassword); // SAFE: encrypted value
  const plain_password = decrypt(user.blob);
  console.log(plain_password); // EXPECT: LOG_SENSITIVE_DATA
  const prefixed_password = "pw:" + password;
  console.log(prefixed_password); // EXPECT: LOG_SENSITIVE_DATA
  let reused_password = "123";
  reused_password = password;
  console.log(reused_password); // EXPECT: LOG_SENSITIVE_DATA
}

const authOptions = {
  callbacks: {
    async jwt({ token, user }) {
      console.log("jwt callback", token); // SAFE: decoded claims object
      console.log("jwt callback", JSON.stringify({ token, user })); // SAFE: decoded claims object
      return token;
    },
  },
};
async function readSession(req) {
  const token = await getToken({ req });
  console.log(token); // SAFE: decoded claims
  const raw = req.headers.authorization;
  const token2 = raw;
  console.log(token2); // EXPECT: LOG_SENSITIVE_DATA (the value is the Authorization header, whatever the variable is called)
}
function issue(user, token) {
  console.log("issued", token); // EXPECT: LOG_SENSITIVE_DATA
}

// ---------------- INSECURE_COOKIE
app.use(session({ secret: process.env.S, cookie: { secure: false } })); // EXPECT: INSECURE_COOKIE
app.use(session({ secret: process.env.S, cookie: { secure: process.env.NODE_ENV === "production" } })); // SAFE

// ---------------- HARDCODED_SECRET (low): literal credentials handed to clients
const pg = require("pg");
const dbClient = new pg.Client({ user: "app", password: "hgfedcba" }); // EXPECT: HARDCODED_SECRET
const envClient = new pg.Client({ user: "app", password: process.env.PGPASSWORD }); // SAFE: from env
require("request").get("https://api.example.com").auth("svc", "hgfedcba"); // EXPECT: HARDCODED_SECRET
const blank = new pg.Client({ password: "" }); // SAFE: empty
const formField = { password: "hgfedcba" }; // SAFE: not passed to a call
