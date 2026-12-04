<?php
function shout_tags(string $text): string
{
    return preg_replace_callback('/\[b\](.*?)\[\/b\]/', function ($m) {
        return strtoupper($m[1]);
    }, $text);
}
