<?php

return [
    'driver' => env('SESSION_DRIVER', 'file'),
    'lifetime' => 120,
    'cookie' => 'app_session',
    'path' => '/',
    'secure' => false,
    'http_only' => true,
    'same_site' => 'lax',
];
