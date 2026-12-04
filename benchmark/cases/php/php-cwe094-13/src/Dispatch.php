<?php

function dispatch(string $action, array $args)
{
    $handlers = [
        'list' => 'handle_list',
        'show' => 'handle_show',
    ];
    if (!isset($handlers[$action])) {
        return null;
    }
    return call_user_func($handlers[$action], $args);
}
