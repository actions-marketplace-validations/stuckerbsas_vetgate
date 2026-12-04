<?php

class Tokens
{
    public function make(): string
    {
        $token = uniqid();
        return $token;
    }
}
