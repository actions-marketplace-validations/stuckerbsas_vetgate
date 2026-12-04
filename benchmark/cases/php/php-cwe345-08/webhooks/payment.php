<?php
require __DIR__ . '/../bootstrap.php';

$raw = file_get_contents('php://input');
$expected = hash_hmac('sha256', $raw, getenv('WEBHOOK_SECRET'));
$given = $_SERVER['HTTP_X_SIGNATURE'] ?? '';
if (!hash_equals($expected, $given)) {
    http_response_code(401);
    exit;
}
$event = json_decode($raw, true);
$order = Order::find($event['order']);
$order->status = 'paid';
$order->save();
