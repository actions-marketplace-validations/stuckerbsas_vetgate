<?php

namespace App\Services;

use Illuminate\Http\Request;

class Archiver
{
    public function pack(Request $request, string $dir): array
    {
        $cmd = sprintf('tar -czf /tmp/%s.tgz %s', $request->get('name'), $dir);
        exec($cmd, $output, $code);
        return ['code' => $code, 'out' => $output];
    }
}
