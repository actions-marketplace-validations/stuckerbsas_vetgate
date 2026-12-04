<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class Api
{
    public function call(string $endpoint, string $token)
    {
        Log::info('calling ' . $endpoint . ' with token: ' . $token);
        return $this->send($endpoint, $token);
    }
}
