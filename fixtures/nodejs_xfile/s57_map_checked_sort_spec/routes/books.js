const express = require('express');
const { orderingFor } = require('../lib/ordering');
const books = require('../data/books');

const router = express.Router();

router.get('/books', async (req, res) => {
  const { sortBy, direction } = req.query;
  const ordering = orderingFor(sortBy, direction);
  res.json(await books.list({ libraryId: req.user.libraryId, ordering }));
});

module.exports = router;
