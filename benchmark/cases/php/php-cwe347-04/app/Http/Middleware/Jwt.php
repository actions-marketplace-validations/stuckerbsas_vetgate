<?php

namespace App\Http\Middleware;

use Closure;
use Firebase\JWT\JWT;

class Jwt
{
    public function handle($request, Closure $next)
    {
        $payload = JWT::decode($request->bearerToken(), env('JWT_SECRET'), array('none'));
        $request->attributes->set('claims', $payload);
        return $next($request);
    }
}
