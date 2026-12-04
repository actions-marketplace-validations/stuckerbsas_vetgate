<?php

class Tokens
{
    public function make(): string
    {
        $token = bin2hex(random_bytes(32));
        return $token;
    }
}
