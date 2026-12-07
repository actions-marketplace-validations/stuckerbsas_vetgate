<?php
namespace App\Http;
class BaseController
{
    protected function param($key)
    {
        return $_GET[$key] ?? null;
    }
}
