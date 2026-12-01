// FIXTURE-RULES: IDOR_UNSCOPED_LOOKUP, AUTH_NO_RATE_LIMIT, UNBOUNDED_EXPORT
import express from "express";
import { requireAuth } from "./auth";

const app = express();

app.get("/orders/:id", requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id); // EXPECT: IDOR_UNSCOPED_LOOKUP
  res.json(order);
});

app.get("/invoices/:invoiceId", requireAuth, async (req, res) => {
  const { invoiceId } = req.params;
  const inv = await Invoice.findByPk(invoiceId); // EXPECT: IDOR_UNSCOPED_LOOKUP
  res.json(inv);
});

app.get("/orders-safe/:id", requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  res.json(order);
});

app.get("/products/:id", requireAuth, async (req, res) => {
  res.json(await Product.findById(req.params.id));
});

app.post("/login", async (req, res) => { // EXPECT: AUTH_NO_RATE_LIMIT
  const user = await User.findOne({ email: req.body.email });
  if (!user || !(await bcrypt.compare(req.body.password, user.hash))) return res.sendStatus(401);
  res.json({ token: sign(user) });
});

app.get("/export/customers", requireAuth, async (req, res) => {
  const rows = await Customer.findAll(); // EXPECT: UNBOUNDED_EXPORT
  res.send(toCsv(rows));
});

app.get("/export/my-orders", requireAuth, async (req, res) => {
  const rows = await Order.findAll({ where: { userId: req.user.id }, limit: 1000 });
  res.send(toCsv(rows));
});

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const s = await getSession(req);
  if (!s) return new Response("no", { status: 401 });
  return Response.json(await prisma.invoice.findUnique({ where: { id: params.id } })); // EXPECT: IDOR_UNSCOPED_LOOKUP
}
