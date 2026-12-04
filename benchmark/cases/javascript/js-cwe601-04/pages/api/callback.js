export default function handler(req, res) {
  const dest = req.query.callbackUrl || '/';
  res.redirect(dest);
}
