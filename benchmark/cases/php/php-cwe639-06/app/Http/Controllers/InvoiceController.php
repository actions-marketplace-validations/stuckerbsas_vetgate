<?php

namespace App\Http\Controllers;

use App\Models\Invoice;

class InvoiceController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function pdf($id)
    {
        $invoice = Invoice::where('user_id', auth()->id())->where('id', $id)->firstOrFail();
        return $invoice->toPdf();
    }
}
