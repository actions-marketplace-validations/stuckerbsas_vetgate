const express = require('express');
const { MercadoPagoConfig, Payment } = require('mercadopago');
const client = new MercadoPagoConfig({ accessToken: process.env.MP_TOKEN });
const app = express();
app.use(express.json());

app.post('/webhook/mp', async (req, res) => {
  const id = req.body.data.id;
  await db.orders.update({ paymentId: id }, { status: 'paid' });
  const payment = await new Payment(client).get({ id });
  console.error('checked', payment.status);
  res.sendStatus(200);
});

app.listen(3000);
