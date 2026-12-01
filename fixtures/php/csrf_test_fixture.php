<?php
// FIXTURE-RULES: CSRF_MISSING

namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;

class VerifyCsrfToken extends Middleware
{
    protected $except = [
        'stripe/webhook',
    ];
}

class VerifyCsrfTokenAll extends Middleware
{
    protected $except = [ // EXPECT: CSRF_MISSING
        '*',
    ];
}

class Routes
{
    public function boot($middleware)
    {
        $middleware->validateCsrfTokens(except: ['*']); // EXPECT: CSRF_MISSING
        $middleware->validateCsrfTokens(except: ['webhooks/*']);
        Route::post('/a', [A::class, 'b'])->withoutMiddleware([VerifyCsrfToken::class]); // EXPECT: CSRF_MISSING
        Route::post('/b', [A::class, 'c'])->withoutMiddleware(['throttle']);
        Route::post('/saml2/acs', [A::class, 'acs'])->withoutMiddleware([VerifyCsrfToken::class]); // SAFE: IdP posts cross-site
        Route::post('/webhooks/stripe', [A::class, 'hook'])->withoutMiddleware([VerifyCsrfToken::class]); // SAFE: signed webhook
    }
}
