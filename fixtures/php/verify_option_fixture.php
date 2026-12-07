<?php
// FIXTURE-RULES: CERT_VALIDATION_DISABLED

// A `verify => false` entry is an HTTP-client option only when the array reaches an HTTP client call or
// constructor, or the file imports an HTTP client. The word "client" in names or comments is not evidence.

use GuzzleHttp\Client;

final class Fetcher
{
    public function make(): Client
    {
        return new Client(['timeout' => 5, 'verify' => false]); // EXPECT: CERT_VALIDATION_DISABLED
    }

    public function call($http, string $url)
    {
        return $http->request('GET', $url, ['verify' => false]); // EXPECT: CERT_VALIDATION_DISABLED
    }
}
