// FIXTURE-RULES: OPEN_REDIRECT
// NestJS: request data that is JSON.parse'd, then a property of the parsed object is the redirect target.
import { Controller, Get, Query, Body, Req, Res, Redirect } from "@nestjs/common";

@Controller("cb")
export class CallbackController {
  @Get("a")
  @Redirect(undefined, 301)
  async vulnReturnObject(@Query("state") state: string): Promise<{ url: string }> {
    const parsed: { returnTo: string } = JSON.parse(state);
    return { url: parsed.returnTo }; // EXPECT: OPEN_REDIRECT
  }

  @Get("b")
  @Redirect()
  async vulnFallback(@Query("state") state: string) {
    const decoded = JSON.parse(state);
    try {
      await this.work(decoded);
    } catch (e) {
      return { url: decoded.onErrorReturnTo ?? "" }; // EXPECT: OPEN_REDIRECT
    }
    return { url: decoded.next || "" }; // EXPECT: OPEN_REDIRECT
  }

  @Get("c")
  vulnResRedirect(@Query("state") state: string, @Res() res: any) {
    const { returnTo } = JSON.parse(state);
    return res.redirect(returnTo); // EXPECT: OPEN_REDIRECT
  }

  @Get("d")
  @Redirect()
  vulnBodyOptional(@Body() body: any) {
    const data = JSON.parse(body.payload);
    return { url: data?.redirectUrl, statusCode: 302 }; // EXPECT: OPEN_REDIRECT
  }

  @Get("e")
  @Redirect()
  vulnCookie(@Req() req: any) {
    const st = JSON.parse(req.cookies.flow);
    return { url: st.back }; // EXPECT: OPEN_REDIRECT
  }

  @Get("f")
  @Redirect()
  vulnPlainQueryParam(@Query("next") next: string) {
    return { url: next }; // EXPECT: OPEN_REDIRECT
  }

  @Get("g")
  @Redirect()
  safeAllowList(@Query("state") state: string) {
    const parsed = JSON.parse(state);
    const target = new URL(parsed.returnTo, "https://app.example.com");
    if (target.origin !== "https://app.example.com") {
      return { url: "/home" };
    }
    return { url: target.pathname };
  }

  @Get("h")
  @Redirect()
  safeRelativeCheck(@Query("state") state: string) {
    const parsed = JSON.parse(state);
    if (!parsed.returnTo.startsWith("/") || parsed.returnTo.startsWith("//")) {
      return { url: "/home" };
    }
    return { url: parsed.returnTo };
  }

  @Get("i")
  @Redirect()
  safeConstant(@Query("state") state: string) {
    const parsed = JSON.parse(state);
    this.audit(parsed.userId);
    return { url: "https://app.example.com/done" };
  }

  @Get("j")
  @Redirect()
  safeConfigTarget(@Query("state") state: string) {
    const parsed = JSON.parse(state);
    return { url: `${process.env.APP_URL}/done?user=${encodeURIComponent(parsed.userId)}` };
  }

  @Get("k")
  @Redirect()
  safeHostList(@Query("state") state: string) {
    const parsed = JSON.parse(state);
    const allowed = ["https://app.example.com", "https://admin.example.com"];
    if (!allowed.includes(new URL(parsed.returnTo).origin)) {
      throw new Error("bad target");
    }
    return { url: parsed.returnTo };
  }

  @Get("l")
  @Redirect()
  safeNotARedirectReturn(@Query("state") state: string) {
    const parsed = JSON.parse(state);
    return { id: parsed.returnTo };
  }
}
