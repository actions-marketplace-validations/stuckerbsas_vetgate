const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const upload = multer({ storage: multer.memoryStorage() });
const app = express();

app.post('/avatar', upload.single('file'), (req, res) => {
  fs.writeFileSync(path.join(__dirname, 'public', 'uploads', req.file.originalname), req.file.buffer);
  res.json({ url: '/uploads/' + req.file.originalname });
});

app.listen(3000);
