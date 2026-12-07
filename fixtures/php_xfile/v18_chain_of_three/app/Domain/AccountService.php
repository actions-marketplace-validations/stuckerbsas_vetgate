<?php
namespace App\Domain;

class AccountService
{
    public function __construct(private AccountGateway $gateway) {}

    public function byName($name)
    {
        return $this->gateway->fetch(trim($name));
    }
}
