<?php
namespace App\Http\Controllers;

use App\Contracts\InvoiceRepository;
use Illuminate\Http\Request;

class InvoiceController
{
    private InvoiceRepository $invoices;

    public function __construct(InvoiceRepository $invoices)
    {
        $this->invoices = $invoices;
    }

    public function show(Request $request)
    {
        return $this->invoices->forCustomer($request->query('customer'));
    }
}
