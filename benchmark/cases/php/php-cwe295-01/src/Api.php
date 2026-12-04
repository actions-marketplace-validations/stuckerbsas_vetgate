<?php

class Api
{
    public function get(string $path)
    {
        $ch = curl_init('https://api.partner.example.com' . $path);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
        return curl_exec($ch);
    }
}
