<?php

namespace App\Console;

class Uptime
{
    public function report(): array
    {
        $label = $_GET['label'] ?? 'server';
        $load = exec('uptime');
        return ['label' => htmlspecialchars($label), 'load' => $load];
    }
}
