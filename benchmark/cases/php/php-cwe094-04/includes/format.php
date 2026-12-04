<?php
function shout_tags(string $text): string
{
    return preg_replace('/\[b\](.*?)\[\/b\]/e', 'strtoupper("$1")', $text);
}

function strip(string $s): string
{
    return trim(preg_replace('/\s+/', ' ', $s));
}
