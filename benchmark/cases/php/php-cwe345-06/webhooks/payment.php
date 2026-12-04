<?php
require __DIR__ . '/../bootstrap.php';

$event = json_decode(file_get_contents('php://input'), true);
$order = Order::find($event['order']);
if ($event['type'] === 'payment.completed') {
    $order->status = 'approved';
    $order->save();
}
http_response_code(200);
