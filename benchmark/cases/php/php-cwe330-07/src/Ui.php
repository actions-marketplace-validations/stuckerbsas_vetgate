<?php

function jitter(): int
{
    $delay = mt_rand(100, 400);
    $color = rand(0, 255);
    $pick = uniqid('row_');
    return $delay + $color + strlen($pick);
}
