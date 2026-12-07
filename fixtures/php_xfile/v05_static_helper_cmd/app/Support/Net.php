<?php
namespace App\Support;

class Net
{
    public static function ping($host)
    {
        return shell_exec('ping -c 1 ' . $host); // EXPECT: CMD_INJ
    }
}
