<?php
namespace App\Data;

use App\Support\Guard;
use Illuminate\Support\Facades\DB;

class InvoiceService
{
    public function load($number)
    {
        Guard::assertNumeric($number);
        return DB::select("SELECT * FROM invoices WHERE number = " . $number);
    }
}
