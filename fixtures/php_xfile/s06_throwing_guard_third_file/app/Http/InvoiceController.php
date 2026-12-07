<?php
namespace App\Http;

use App\Data\InvoiceService;
use Illuminate\Http\Request;

class InvoiceController
{
    public function show(Request $request, InvoiceService $svc)
    {
        return $svc->load($request->input('number'));
    }
}
