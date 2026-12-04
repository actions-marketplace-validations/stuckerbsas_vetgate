<?php

namespace App\Services;

use GuzzleHttp\Client;

class Crm
{
    public function client(): Client
    {
        return new Client([
            'base_uri' => 'https://crm.internal.example.com',
            'verify' => '/etc/ssl/certs/internal-ca.pem',
        ]);
    }
}
