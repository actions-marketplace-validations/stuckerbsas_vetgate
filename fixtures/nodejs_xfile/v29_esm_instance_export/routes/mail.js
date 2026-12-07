import { mailer } from '../lib/mailer.js';
export function register(app) {
  app.post('/send', async (req, res) => {
    await mailer.sendReport(req.body.recipient);
    res.sendStatus(204);
  });
}
