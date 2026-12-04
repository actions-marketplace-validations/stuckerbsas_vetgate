<?php
$body = file_get_contents('php://input');
$event = unserialize($body);
if (is_array($event) && isset($event['type'])) {
    error_log('event ' . $event['type']);
}
