<?php

namespace App\Http\Controllers;

use App\Models\Invoice;
use Illuminate\Http\Request;

class InvoiceController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function pdf(Request $request)
    {
        $invoice = Invoice::findOrFail($request->route('id'));
        return $invoice->toPdf();
    }
}
