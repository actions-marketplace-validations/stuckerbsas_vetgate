"""Graph vs naive (text search + whole-file reads) on realistic agent questions. Questions, expected answers and plans were
written from the repo source BEFORE any graph query was run.
Usage: python tools/graph_bench.py <calib-dir> <db-dir> [repo...]"""
import json
import os
import re
import sys
from pathlib import Path

from vetgate.graph import fmt
from vetgate.graph.adapters import adapter_for
from vetgate.graph.cli import parser, run_query
from vetgate.graph.store import SKIP_DIRS, Graph

# (question, naive search regexes, graph plan [cli args], expected (path substring, symbol text))
Q = {
"eShop": [
 ("where is the order total computed", [r"total"], ["where Total"], ("Ordering.Domain/AggregatesModel/OrderAggregate/Order.cs", "GetTotal")),
 ("who calls Order.AddOrderItem", [r"AddOrderItem"], ["callers Order.AddOrderItem"], ("Commands/CreateOrderCommandHandler.cs", "Handle")),
 ("what handles POST /api/orders", [r"api/orders", r"CreateOrderAsync"], ["route POST /api/orders"], ("Ordering.API/Apis/OrdersApi.cs", "CreateOrderAsync")),
 ("what does CreateOrderAsync call", [r"CreateOrderAsync"], ["callees OrdersApi.CreateOrderAsync"], ("Commands/CreateOrderCommand.cs", "CreateOrderCommand")),
 ("where is the RabbitMQ publish implemented", [r"PublishAsync"], ["where PublishAsync"], ("EventBusRabbitMQ/RabbitMQEventBus.cs", "PublishAsync")),
 ("which tests cover Order.AddOrderItem", [r"AddOrderItem", r"Builder"], ["tests Order.AddOrderItem"], ("Ordering.UnitTests/Domain/OrderAggregateTest.cs", "test")),
 ("who handles the ProductPriceChanged event in webhooks", [r"PriceChanged"], ["where ProductPriceChangedIntegrationEventHandler"], ("Webhooks.API/IntegrationEvents/ProductPriceChangedIntegrationEventHandler.cs", "ProductPriceChangedIntegrationEventHandler")),
 ("outline of OrdersApi.cs", [r"OrdersApi"], ["file src/Ordering.API/Apis/OrdersApi.cs"], ("Ordering.API/Apis/OrdersApi.cs", "CancelOrderAsync")),
 ("where does basket checkout happen in the web app", [r"checkout"], ["where Checkout"], ("WebApp/Services/BasketState.cs", "CheckoutAsync")),
 ("show the code of Order.AddOrderItem", [r"AddOrderItem"], ["show Order.AddOrderItem"], ("Order.cs", "AddOrderItem")),
],
"juice-shop": [
 ("what handles POST /rest/user/login", [r"user/login", r"function login"], ["route /rest/user/login"], ("routes/login.ts", "login")),
 ("where is the JWT authorization middleware defined", [r"isAuthorized"], ["where isAuthorized"], ("lib/insecurity.ts", "isAuthorized")),
 ("who uses isAuthorized", [r"isAuthorized"], ["callers lib/::isAuthorized"], ("server.ts", "configureApp")),
 ("what handles POST /rest/basket/:id/checkout", [r"basket/:id/checkout", r"function placeOrder"], ["route checkout"], ("routes/order.ts", "placeOrder")),
 ("what does placeOrder call", [r"placeOrder"], ["callees routes/order.ts::placeOrder"], ("lib/insecurity.ts", "hash")),
 ("outline of routes/basket.ts", [r"retrieveBasket"], ["file routes/basket.ts"], ("routes/basket.ts", "retrieveBasket")),
 ("show retrieveBasket", [r"retrieveBasket"], ["show routes/basket.ts::retrieveBasket"], ("routes/basket.ts", "retrieveBasket")),
 ("where are product reviews created", [r"createProductReview"], ["where createProductReviews"], ("routes/createProductReviews.ts", "createProductReviews")),
 ("where is the password hashed", [r"md5|createHash|hash"], ["where hash"], ("lib/insecurity.ts", "hash")),
 ("which tests cover isAuthorized", [r"isAuthorized", r"insecurity"], ["tests lib/::isAuthorized"], ("test/server/insecurity.unit.test.ts", "test")),
],
"cal.com": [
 ("where is handlePaymentSuccess defined", [r"handlePaymentSuccess"], ["where handlePaymentSuccess"], ("_utils/payments/handlePaymentSuccess.ts", "handlePaymentSuccess")),
 ("who calls handlePaymentSuccess", [r"handlePaymentSuccess"], ["callers handlePaymentSuccess"], ("paypal/api/webhook.ts", "")),
 ("where is the Stripe payment service", [r"StripePaymentService|class .*Stripe.*Service"], ["where StripePaymentService"], ("stripepayment/lib/PaymentService.ts", "StripePaymentService")),
 ("where is the tRPC getSchedule handler", [r"getSchedule"], ["where getScheduleHandler"], ("slots/getSchedule.handler.ts", "getScheduleHandler")),
 ("who calls checkRateLimitAndThrowError in signup", [r"checkRateLimitAndThrowError"], ["callers checkRateLimitAndThrowError"], ("api/auth/signup/route.ts", "")),
 ("outline of BookingRepository.ts", [r"class BookingRepository"], ["file packages/features/bookings/repositories/BookingRepository.ts"], ("repositories/BookingRepository.ts", "BookingRepository")),
 ("show _createBooking in handleNewBooking", [r"_createBooking"], ["show handleNewBooking/createBooking.ts::_createBooking"], ("handleNewBooking/createBooking.ts", "_createBooking")),
 ("what does getScheduleHandler call", [r"getScheduleHandler"], ["callees getSchedule.handler.ts::getScheduleHandler"], ("di/containers/AvailableSlots.ts", "getAvailableSlotsService")),
 ("what handles GET /available slots in API v2", [r"available"], ["route /available"], ("slots-2024-04-15/controllers/slots.controller.ts", "getAvailableSlots")),
 ("what handles POST /api/cancel (Next app router)", [r"api/cancel"], ["route /api/cancel"], ("apps/web/app/api/cancel/route.ts", "POST")),
],
"OrchardCore": [
 ("where is the content manager implemented", [r"class DefaultContentManager|ContentManager"], ["where DefaultContentManager"], ("OrchardCore.ContentManagement/DefaultContentManager.cs", "DefaultContentManager")),
 ("who calls SetupService.SetupAsync", [r"SetupAsync"], ["callers SetupService.SetupAsync"], ("AutoSetup/Services/AutoSetupService.cs", "")),
 ("what handles api/tenants routes", [r"api/tenants", r"TenantApiController"], ["route api/tenants"], ("Tenants/Controllers/TenantApiController.cs", "Create")),
 ("outline of DefaultContentManager.cs", [r"DefaultContentManager"], ["file src/OrchardCore/OrchardCore.ContentManagement/DefaultContentManager.cs"], ("DefaultContentManager.cs", "GetAsync")),
 ("show DefaultContentManager.PublishAsync", [r"PublishAsync"], ["show DefaultContentManager.PublishAsync"], ("DefaultContentManager.cs", "PublishAsync")),
 ("what does SetupService.SetupAsync call", [r"SetupAsync"], ["callees SetupService.SetupAsync"], ("Setup.Core/Services/SetupService.cs", "SetupInternalAsync")),
 ("which tests cover RecipeExecutor.ExecuteAsync", [r"ExecuteAsync", r"RecipeExecutor"], ["tests RecipeExecutor.ExecuteAsync"], ("Recipes/RecipeExecutorTests.cs", "")),
 ("where is the user service", [r"UserService"], ["where UserService"], ("Users.Core/Services/UserService.cs", "UserService")),
 ("where is the shell host (tenant manager)", [r"class ShellHost"], ["where ShellHost"], ("OrchardCore/Shell/ShellHost.cs", "ShellHost")),
 ("what handles api/queries", [r"api/queries", r"QueryApiController"], ["route api/queries"], ("Queries/Controllers/QueryApiController.cs", "")),
],
}


BODY = re.compile(r"(?i)^(show|outline|what does|which tests)")


def naive(question, greps, expected, files_cache):
    """Text search (<=250 lines per search, like a capped grep) then whole files read in match-count order, until the expected
    file is read (max 8 files). Found if the expected path+symbol shows in a search line or in a read file."""
    path_sub, sym = expected
    body = bool(BODY.match(question))
    if question.startswith("outline of"):   # the path is in the question: the agent just reads the file
        rel = next((p for p in files_cache if path_sub in p), None)
        return (fmt.tokens(chr(10).join(files_cache[rel])) + 1, True, "read the file") if rel else (0, False, "missing")
    tokens = 0
    counts: dict = {}
    for g in greps:
        rx = re.compile(g, re.I)
        out = []
        for rel, lines in files_cache.items():
            for i, l in enumerate(lines):
                if rx.search(l):
                    out.append(f"{rel}:{i + 1}:{l.strip()[:200]}")
                    counts[rel] = counts.get(rel, 0) + 1
        out = out[:250]
        tokens += fmt.tokens("grep " + g) + sum(fmt.tokens(x) + 1 for x in out)
        if sym and not body and any(path_sub in x.split(":", 2)[0] and sym in x.split(":", 2)[2] for x in out):
            return tokens, True, "search line"
    # an agent opens source files before tests / frontend / generated snippets; then the most matches; then the shortest path
    weak = re.compile(r"(?i)(^|/)(test|tests|spec|e2e|frontend|data/static|playwright|__tests__)(/|$)|\.(test|spec)\.")
    ranked = sorted(counts, key=lambda p: (bool(weak.search(p)), -counts[p], len(p), p))
    for n, rel in enumerate(ranked[:8], 1):
        text = "\n".join(files_cache[rel])
        tokens += fmt.tokens(text) + 1
        if path_sub in rel and (not sym or sym in text):
            return tokens, True, f"read {n} files"
    return tokens, False, f"not reached ({min(len(ranked), 8)} files read)"


def graph_run(g, plan, style):
    total, outs = 0, []
    for cmd in plan:
        verb, _, rest = cmd.partition(" ")
        a = parser().parse_args([verb, rest, "--style", style] if rest else [verb, "--style", style])
        out = run_query(g, a)
        outs.append(out)
        total += fmt.tokens(out) + fmt.tokens("vetgate graph " + cmd)
    return total, outs


def _legend(o, path_sub):
    return any(path_sub in l for l in o.splitlines() if "=" in l.split(" ")[0])


def main():
    calib, dbs = Path(sys.argv[1]), Path(sys.argv[2])
    res = {}
    for repo in sys.argv[3:] or list(Q):
        root = calib / repo
        g = Graph(root, create=False, db=dbs / f"{repo}.db")
        cache = {}
        for d, ds, fs in os.walk(root):
            ds[:] = [x for x in ds if x not in SKIP_DIRS]
            for f in fs:
                if adapter_for(f):
                    p = os.path.join(d, f)
                    try:
                        cache[os.path.relpath(p, root).replace("\\", "/")] = Path(p).read_text(encoding="utf-8", errors="replace").splitlines()
                    except OSError:
                        pass
        rows = []
        for q, greps, plan, exp in Q[repo]:
            nt, nf, how = naive(q, greps, exp, cache)
            row = {"q": q, "naive_tokens": nt, "naive_found": nf, "naive_how": how, "calls": len(plan)}
            for st in fmt.STYLES:
                t, outs = graph_run(g, plan, st)
                ok = any(exp[0] in o or _legend(o, exp[0].split("/")[-1]) for o in outs) and (not exp[1] or any(exp[1] in o for o in outs))
                row[f"g_{st}"], row[f"found_{st}"] = t, bool(ok)
                if st == "c":
                    row["sample"] = outs[0][:500]
            rows.append(row)
        res[repo] = rows
        g.close()
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()

