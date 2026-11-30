<?php
// FIXTURE-RULES: IDOR_UNSCOPED_LOOKUP, AUTH_NO_RATE_LIMIT, UNBOUNDED_EXPORT
namespace App\Http\Controllers;

use App\Models\Invoice;
use App\Models\Customer;
use Illuminate\Http\Request;

class InvoiceController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function show($id)
    {
        return Invoice::findOrFail($id); // EXPECT: IDOR_UNSCOPED_LOOKUP
    }

    public function showOwn(Request $request, $id)
    {
        return $request->user()->invoices()->findOrFail($id);
    }

    public function export()
    {
        return Customer::all(); // EXPECT: UNBOUNDED_EXPORT
    }

    public function exportPaged()
    {
        return Customer::paginate(100);
    }
}

class SessionController extends Controller
{
    public function login(Request $request) // EXPECT: AUTH_NO_RATE_LIMIT
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            return redirect('/home');
        }
        return back();
    }
}
