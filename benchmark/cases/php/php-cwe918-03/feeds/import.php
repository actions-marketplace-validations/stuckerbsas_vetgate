<?php
function import_feed(): array
{
    $feed = $_POST['feed'];
    $xml = file_get_contents($feed);
    return json_decode(json_encode(simplexml_load_string($xml)), true);
}

print_r(import_feed());
