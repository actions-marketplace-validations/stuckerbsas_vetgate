<?php

class Auth
{
    public function hashPassword(string $password, string $salt): string
    {
        return sha1($salt . $password);
    }

    public function token(): string
    {
        return bin2hex(random_bytes(16));
    }
}
