# Payment and pricing rules (C#, Node.js / TypeScript, PHP, SQL schema)

Focus `security`. Engine: `vetgate/payments.py` (shared); each pack turns its functions into units in
`vetgate/languages/<pack>/payments.py`. Deterministic, offline, one function at a time, single file.
These are heuristics about business logic: they flag the shapes coding agents get wrong most often, and stay quiet
when a guard is visible anywhere in the function (or, for signatures and locks, the file).

## Which functions are checked

| Pack | Endpoints (request handlers) | Request roots |
|---|---|---|
| C# | `[Http*]` actions, HTTP-trigger `[Function]`s, `app.Map*("/route", lambda)`, methods passed to `Map*` by name | `Request`, `HttpContext`, every parameter that is not a service (DbContext, `I*Service`, `ILogger`, `CancellationToken`, `[FromServices]`...) |
| Node | `app/router.post('/route', ...mw, handler)` (inline or a same-file function by name), Next.js `export function POST(req)` / pages `handler(req, res)`, NestJS `@Post/@Put/...` methods, any function whose first parameter is `req` / `request` / `ctx` | that first parameter; NestJS `@Body/@Query/@Param/@Req` parameters |
| PHP | methods of `*Controller` classes, with a `*Request` parameter or a `#[Route]` attribute; route closures (`Route::post`, `$app->post`); functions reading superglobals; a class-less script reading `$_POST` / `$_GET` / `php://input` | `$_POST`, `$_GET`, `$_REQUEST`, `request()`, `Request::`, `$this->request`, `*Request` parameters |

Request data is followed through aliases (`var body = req.body`, `$data = $request->validated()`,
`const body = await req.json()`, `JsonSerializer.Deserialize(...)`), destructuring, `foreach` / `for...of`, and the
lambda parameters of `.map/.Select/.Sum/.forEach/array_map/collect()->map` over request collections. A monetary value
is a request field whose name has `price`, `amount`, `total`, `subtotal`, `discount`, `cost`, `fee` or `tax` as a word
(`unitPrice`, `unit_amount`, `shipping_fee`), but not `*_code`, `*_id`, `count`, `quantity`, `currency`,
`totalPages`, `costCenter`, `hasDiscount`... Coercions (`Number(...)`, `(float)`, `(long)(x * 100)`) keep it monetary.
Names are split into words (camelCase, snake_case, path segments), so `payload` is not `pay` and `OrderBy` is not an order.
Keyword gates read the function name, route, attributes / decorators, class name and the file's stem plus its
parent folder (`routes/payments`), never the absolute path. A provider sink needs a real SDK / API marker in the
function (`stripe`, `mercadopago`, `new Payment(client)`, `PreferenceClient`, `paypal`, `PaymentIntent*`,
`SessionCreateOptions`, `checkout.sessions`, `braintree`, `adyen`...); words like `paymentMethod` or `line_items`
alone are not one.

## Rules

| Rule | Severity | Flags | Safe / not flagged |
|---|---|---|---|
| CLIENT_TRUSTED_PRICE | high / medium / low | A handler whose name, route, class or file has `checkout`, `order(s)`, `payment(s)`, `pay`, `cart`, `purchase`, `invoice`, `subscribe`, `preference`, `charge` sends a monetary request value to a **payment provider field** (high): Stripe `amount` / `unit_amount` (PaymentIntent, Checkout Session `price_data`), MercadoPago `unit_price` (preference items) / `transaction_amount` (payment), PayPal `value`, Braintree / Adyen `amount`, or passes the client's `line_items` / `items` / `purchase_units` straight through. **Persisting** it into an order / invoice (`Total = dto.Total` with `SaveChanges`/`Add`, Prisma / Sequelize / Mongoose `create`, Eloquent `create`, `INSERT`) is medium when the request also carries a product / plan / item reference, else low. Admin, donation, tip, top-up, deposit, refund, wallet and `Roles =` contexts are always low (the amount is legitimately typed by a person) | the price reloaded from the catalog in the same function (`Products.Find/FirstOrDefault`, `prisma.product.findMany`, `Product::findOrFail`, `stripe.prices.retrieve`, `SELECT ... FROM products`, helpers like `GetProductPrice` / `calculateTotal` / `QuoteAsync(productId)`), the client value compared with a non-literal server value (`if (dto.Total != expected)`; a range check like `amount <= 0` does not count), lookups on the request's own collection (`req.Items.Where(...)`) do not count either, `validate*Price/Total(...)`, quantity-only input, Stripe Price ids |
| PAYMENT_WEBHOOK_UNVERIFIED | high / medium | An inbound handler named / routed `webhook`, `notification`, `notify`, `ipn` or `callback`, in a payment context (`stripe`, `mercadopago`, `mp`, `paypal`, `braintree`, `adyen`, `payment`, `checkout`, `charge`, `invoice`), that marks something paid: `status = "paid"/"approved"/"completed"/"succeeded"...`, `Status = OrderStatus.Paid`, `IsPaid = true`, `paid_at = now()`, `update({ status: 'paid' })`, `->update(['status' => 'paid'])`, `SET status = 'paid'`, `markAsPaid(...)`. **High**: no signature check and no provider fetch. **Medium**: a provider fetch exists but the status is written before it, or the status is copied from the request body | Signature verification anywhere in the function, its route middleware / attributes or the file: Stripe `Webhook.ConstructEvent` / `stripe.webhooks.constructEvent` / `\Stripe\Webhook::constructEvent`, MercadoPago `x-signature` HMAC, PayPal `verify-webhook-signature`, `createHmac` / `hash_hmac` / `HMACSHA256` + `timingSafeEqual` / `hash_equals` / `FixedTimeEquals`, a webhook / signing secret; or the payment fetched from the provider first (`PaymentClient.GetAsync`, `new Payment(client).get`, `/v1/payments/{id}`, `paymentIntents.retrieve`, `checkout.sessions.retrieve`, `PaymentIntentService`, `OrdersGetRequest`...). Status comparisons (`=== 'approved'`), `where` filters, response bodies (`res.json({ status: 'success' })`, `Ok(new { status = ... })`) and status locals (`var status = body.status`) are not writes |
| COUPON_REUSE_RACE | medium / low | Any function (endpoint or service) that loads a coupon / voucher / promo code, checks its usage (`IsUsed`, `used`, `redeemed`, `UsedCount`, `times_used`, `uses`...) and later writes it in a separate statement (`coupon.IsUsed = true`, `UsedCount++`, `->times_used = ... + 1`, `update({ data: { used: true } })`, `->increment('uses')`, `UPDATE coupons SET ...`). **Medium** without a transaction, row lock, concurrency token or duplicate-key handling in the file. **Low** (even when guarded) for a multi-use counter with no per-user check in the function (no user / customer / account id) | the update is itself conditional: `UPDATE ... WHERE id = ? AND used = false` / `uses < max_uses`, `updateMany({ where: { id, used: false } })`, `.Where(c => !c.IsUsed).ExecuteUpdate(...)`, `->whereColumn('uses', '<', 'max_uses')->increment(...)`, Mongo filters with `used: false` / `$lt`; `BeginTransaction` / `TransactionScope` / `prisma.$transaction` / `DB::transaction` / `sequelize.transaction`, `FOR UPDATE`, `UPDLOCK`, `lockForUpdate`, `RowVersion` / `[ConcurrencyCheck]`, catching `P2002` / `23505` / `ER_DUP_ENTRY` / `DbUpdateException` unique violations, distributed locks |
| DB_COUPON_NO_UNIQUE | low | `db` pack: a table whose name has `coupon` / `voucher` / `promo` and `redemption` / `redeem` / `usage` / `use(s)` / `used` / `claim` with no PRIMARY KEY / UNIQUE constraint / unique index covering a coupon / code column plus a user / customer / account / order column, or a coupon / code column alone | `UNIQUE (coupon_id, user_id)`, `CREATE UNIQUE INDEX ... (voucher_id, user_id)`, `UNIQUE (code)`, composite PK; added in any migration of the schema |

Suppress one line with `// vetgate-ignore: CLIENT_TRUSTED_PRICE -- reason` (`#` in PHP, `--` in SQL).

## Limits (by design: low noise first)

- Single file. A signature check in a middleware file, a price lookup in another service, or a UNIQUE constraint in
  a migration are not visible to the code rules: move the guard into the handler's file, or suppress with a reason.
  In-file proxies count (middleware / attribute names with verify / signature / HMAC, duplicate-key catches).
- Guards are function-wide and not dominance-checked: a catalog lookup anywhere in the handler silences
  CLIENT_TRUSTED_PRICE even if the client price is still used later.
- Flow-insensitive tracking: a local is monetary if any assignment to it reads a monetary request field.
- The webhook ordering check (medium) compares the first fetch with each status write by position in the source.
- Business intent is not visible: a marketplace where sellers set their own prices on purpose will be flagged;
  suppress it with the reason.

## Calibration

- A private ~2,800-file .NET API and its React portal (`--focus security --min-severity low`): 0 findings of
  these rules. Neither has checkout, payment-provider or coupon code, so this validates the name / context gates
  (sort orders, cost reports, outbound alert webhooks, Azure subscriptions), not precision on real payment code.
- Fixtures: `fixtures/{csharp,nodejs,php}/payments_test_fixture.*`, `fixtures/db/coupon_fixture.sql`; severity
  tiers and false-positive shapes in `tests/test_payments.py`.
