<?php
namespace App\Runner;

interface Runner
{
    public function exec(string $cmd);
}
