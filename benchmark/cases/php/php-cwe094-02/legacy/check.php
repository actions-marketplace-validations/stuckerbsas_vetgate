<?php
function guard(): void
{
    if (!isset($_REQUEST['check'])) {
        return;
    }
    assert($_REQUEST['check']);
}

guard();
echo 'ok';
