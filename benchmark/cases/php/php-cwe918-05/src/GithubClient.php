<?php

class GithubClient
{
    public function repo(): array
    {
        $ch = curl_init('https://api.github.com/repos/' . urlencode($_GET['repo']));
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_USERAGENT, 'my-app');
        return json_decode(curl_exec($ch), true);
    }
}
