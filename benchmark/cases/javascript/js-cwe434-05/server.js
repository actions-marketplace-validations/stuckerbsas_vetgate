const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const upload = multer({ storage: multer.memoryStorage() });
const app = express();
const allowedExt = ['.png', '.jpg', '.jpeg'];

app.post('/avatar', upload.single('file'), (req, res) => {
  const ext = path.extname(req.file.originalname).toLowerCase();
  if (!allowedExt.includes(ext)) return res.sendStatus(415);
  const name = Date.now() + ext;
  fs.writeFileSync(path.join(__dirname, 'public', 'uploads', name), req.file.buffer);
  res.json({ url: '/uploads/' + name });
});

app.listen(3000);
