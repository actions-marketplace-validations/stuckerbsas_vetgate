<?php
// FIXTURE-RULES: INSECURE_COOKIE

return [
    'driver' => env('SESSION_DRIVER', 'file'),
    'lifetime' => 525600, // EXPECT: INSECURE_COOKIE
    'expire_on_close' => false,
    'cookie' => 'laravel_session',
    'path' => '/',
    'domain' => '.example.com', // EXPECT: INSECURE_COOKIE
    'secure' => env('SESSION_SECURE_COOKIE'),
    'http_only' => true,
    'same_site' => 'none', // EXPECT: INSECURE_COOKIE
];
