<?php
namespace App\Http;

use App\Domain\AccountService;
use Illuminate\Http\Request;

class AccountController
{
    public function lookup(Request $request, AccountService $svc)
    {
        return $svc->byName($request->input('name'));
    }
}
