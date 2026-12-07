const ALLOWED = new Set(['api.example.com', 'cdn.example.com']);
exports.isAllowedHost = (u) => ALLOWED.has(new URL(u).hostname);
