<?php

function save_theme(string $theme): void
{
    setcookie('theme', $theme, time() + 3600 * 24 * 365, '/');
}
