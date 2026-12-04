<?php
function load_state(): array
{
    $raw = base64_decode($_POST['data']);
    return unserialize($raw);
}

var_export(load_state());
