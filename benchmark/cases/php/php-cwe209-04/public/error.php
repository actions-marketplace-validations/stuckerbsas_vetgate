<?php
function show_error(Throwable $e): void
{
    echo '<h1>Something broke</h1>';
    echo '<pre>' . $e->getTraceAsString() . '</pre>';
}
