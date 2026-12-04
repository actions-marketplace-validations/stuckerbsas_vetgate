import express from 'express';
import { prisma } from './db';
import { authenticate } from './auth';

const app = express();

app.get('/invoices/:id', authenticate, async (req, res) => {
  const invoice = await prisma.invoice.findUnique({ where: { id: Number(req.params.id) } });
  res.json(invoice);
});

app.listen(3000);
