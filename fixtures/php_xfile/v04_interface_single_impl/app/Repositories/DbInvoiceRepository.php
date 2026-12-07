<?php
namespace App\Repositories;

use App\Contracts\InvoiceRepository;
use Illuminate\Support\Facades\DB;

class DbInvoiceRepository implements InvoiceRepository
{
    public function forCustomer($customer)
    {
        return DB::select("SELECT * FROM invoices WHERE customer = '$customer'"); // EXPECT: SQL_INJ
    }
}
