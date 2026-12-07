const express = require('express');
const multer = require('multer');
const { storeUploads } = require('../lib/uploads');
const upload = multer({ storage: multer.diskStorage({}) });
const router = express.Router();

router.post('/upload', upload.array('files'), async (req, res) => {
  await storeUploads(req.files);
  res.json({ ok: true });
});

module.exports = router;
