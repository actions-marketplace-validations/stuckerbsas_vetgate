<?php
namespace App\Net;

class Pinger
{
    public function host($host)
    {
        return shell_exec('ping -c 1 ' . $host);
    }
}
