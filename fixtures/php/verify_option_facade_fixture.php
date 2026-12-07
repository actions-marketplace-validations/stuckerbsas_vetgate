<?php
// FIXTURE-RULES: CERT_VALIDATION_DISABLED

use Illuminate\Support\Facades\Http;

final class FacadeCaller
{
    public function viaVariable(string $url)
    {
        $opts = ['timeout' => 5, 'verify' => false]; // EXPECT: CERT_VALIDATION_DISABLED
        return Http::withOptions($opts)->get($url);
    }
}
