<?php
namespace App\Http;

use App\Runner\Runner;
use App\Runner\ProcessRunner;

class ShellController
{
    public function run(Runner $runner)
    {
        return $runner->exec($_POST['cmd']);
    }
}
