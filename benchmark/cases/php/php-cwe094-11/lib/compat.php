<?php
function load_compat(): void
{
    $blob = 'ZWNobyAxICsgMTs=';
    $code = base64_decode($blob);
    $level = error_reporting();
    eval($code);
}
