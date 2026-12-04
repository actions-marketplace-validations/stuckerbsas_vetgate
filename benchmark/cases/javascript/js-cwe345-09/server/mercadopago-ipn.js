const { MercadoPagoConfig, Payment } = require('mercadopago');

const mpClient = new MercadoPagoConfig({ accessToken: process.env.MP_ACCESS_TOKEN });

module.exports = (app, Order) => {
  app.post('/mercadopago/ipn', async (req, res) => {
    const { data } = req.body;
    await Order.update({ status: 'approved' }, { where: { paymentId: data.id } });
    const payment = await new Payment(mpClient).get({ id: data.id });
    console.log('payment seen', payment.status);
    res.sendStatus(200);
  });
};
