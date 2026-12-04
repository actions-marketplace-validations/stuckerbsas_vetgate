import fs from 'fs';
import path from 'path';

const DOCS = path.join(process.cwd(), 'docs');

function loadDoc(slug) {
  return fs.readFileSync(path.join(DOCS, slug), 'utf8');
}

export default function handler(req, res) {
  const body = loadDoc(req.query.slug);
  res.status(200).json({ body });
}
