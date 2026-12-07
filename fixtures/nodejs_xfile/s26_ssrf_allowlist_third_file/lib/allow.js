const HOSTS = ['hooks.partner.example.com', 'api.partner.example.com'];
exports.allowedTarget = (raw) => {
  const url = new URL(raw);
  if (!HOSTS.includes(url.hostname)) throw new Error('host not allowed');
  return url.toString();
};
