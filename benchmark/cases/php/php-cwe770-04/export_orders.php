<?php
require 'bootstrap.php';

function export_orders(): void
{
    $orders = Order::orderBy('id')->limit(1000)->get();
    header('Content-Type: text/csv');
    header('Content-Disposition: attachment; filename="orders.csv"');
    $out = fopen('php://output', 'w');
    foreach ($orders as $o) {
        fputcsv($out, [$o->id, $o->total]);
    }
}

export_orders();
