import express from 'express';
import { Order } from './models';

const app = express();
app.use(express.json());

app.post('/webhook/mercadopago', async (req, res) => {
  const status = req.body.data.status;
  await Order.updateOne({ ref: req.body.data.external_reference }, { status: status });
  res.sendStatus(200);
});

app.listen(3000);
