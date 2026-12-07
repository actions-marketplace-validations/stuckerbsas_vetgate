<?php
namespace App\Runner;

class ProcessRunner implements Runner
{
    public function exec(string $cmd)
    {
        return system($cmd); // EXPECT: CMD_INJ
    }
}
