<?php

final class Probe
{
    public static function run(): string
    {
        $target = $_SERVER['HTTP_X_FORWARDED_HOST'];
        $desc = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = proc_open('curl -sI http://' . $target . '/health', $desc, $pipes);
        $out = stream_get_contents($pipes[1]);
        proc_close($proc);
        return $out;
    }
}
