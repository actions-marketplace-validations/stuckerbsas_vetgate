<?php

class Webhooks
{
    private $logger;

    public function verify(string $payload, string $apiSecret): bool
    {
        $this->logger->debug('verifying webhook', ['secret' => $apiSecret]);
        return hash_equals(hash_hmac('sha256', $payload, $apiSecret), $_SERVER['HTTP_X_SIG'] ?? '');
    }
}
