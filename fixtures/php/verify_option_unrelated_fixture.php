<?php
// FIXTURE-RULES: CERT_VALIDATION_DISABLED

// A form-field definition with a `verify` key in a file that talks about clients and http but imports no
// HTTP client and hands the array to no HTTP call: not a TLS option.

final class ClientProfileForm
{
    // the http client of the portal never reads this
    public function fields(): array
    {
        $clientName = 'profile';
        return [
            'email' => ['type' => 'text', 'verify' => false],
            'name' => ['type' => 'text', 'verify' => false],
            'group' => $clientName,
        ];
    }
}
