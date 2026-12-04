<?php

namespace App\Services;

use GuzzleHttp\Client;

class Crm
{
    public function client(): Client
    {
        return new Client([
            'base_uri' => 'https://crm.internal.example.com',
            'timeout' => 10,
            'verify' => false,
        ]);
    }
}
