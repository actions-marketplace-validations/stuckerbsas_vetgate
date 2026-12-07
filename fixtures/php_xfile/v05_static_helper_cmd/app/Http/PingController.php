<?php
namespace App\Http;

use App\Support\Net;

class PingController
{
    public function ping()
    {
        return Net::ping($_GET['host']);
    }
}
