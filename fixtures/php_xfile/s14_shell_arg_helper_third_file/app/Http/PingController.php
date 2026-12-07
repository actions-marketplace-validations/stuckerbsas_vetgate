<?php
namespace App\Http;

use App\Net\Pinger;
use App\Support\Shell;

class PingController
{
    public function ping(Pinger $pinger)
    {
        return $pinger->host(Shell::arg($_GET['host']));
    }
}
