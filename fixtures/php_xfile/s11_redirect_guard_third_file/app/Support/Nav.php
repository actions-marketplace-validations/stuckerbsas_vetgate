<?php
namespace App\Support;

class Nav
{
    public static function go($url)
    {
        header('Location: ' . $url);
        exit;
    }
}
