<?php
namespace App\Clients;

class Fetcher
{
    public function get($url)
    {
        $ch = curl_init($url); // EXPECT: SSRF
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        return curl_exec($ch);
    }
}
