import express from 'express';
import multer from 'multer';
import fs from 'fs';

const upload = multer({ dest: 'tmp/' });
const app = express();

app.post('/attach', upload.single('f'), (req, res) => {
  const target = './data/attachments/' + req.file!.originalname;
  fs.copyFileSync(req.file!.path, target);
  res.sendStatus(201);
});

app.listen(3000);
