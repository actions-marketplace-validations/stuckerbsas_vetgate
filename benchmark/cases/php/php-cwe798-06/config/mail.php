<?php

return [
    'driver' => env('MAIL_DRIVER', 'smtp'),
    'host' => env('MAIL_HOST', 'smtp.mailgun.org'),
    'username' => env('MAIL_USERNAME'),
    'password' => env('MAIL_PASSWORD', ''),
    'from' => ['address' => 'hello@example.com', 'name' => 'Example'],
];
