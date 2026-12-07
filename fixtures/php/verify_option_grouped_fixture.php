<?php
// FIXTURE-RULES: CERT_VALIDATION_DISABLED

use GuzzleHttp\{Client as HttpClient, Pool};

final class GroupedImport
{
    public function build(): array
    {
        return ['timeout' => 5, 'verify' => false]; // EXPECT: CERT_VALIDATION_DISABLED
    }
}
