<?php
// FIXTURE-RULES: CERT_VALIDATION_DISABLED

// No import: the evidence is where the options array goes.

final class OptionRoutes
{
    private array $options = [];

    public function nested(string $url)
    {
        return new \GuzzleHttp\Client(['defaults' => ['verify' => false]]); // EXPECT: CERT_VALIDATION_DISABLED
    }

    public function stored($http, string $url)
    {
        $this->options = ['timeout' => 3, 'verify' => false]; // EXPECT: CERT_VALIDATION_DISABLED
        return $http->request('GET', $url, $this->options);
    }

    public function local($http, string $url)
    {
        $o = ['verify' => false]; // EXPECT: CERT_VALIDATION_DISABLED
        return $http->get($url, $o);
    }

    public function wordpress(string $url)
    {
        return wp_remote_get($url, ['sslverify' => false]); // EXPECT: CERT_VALIDATION_DISABLED
    }
}
