<?php
use App\Reports\SalesReport;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/sales', function (Request $request) {
    return SalesReport::run($request->input('sort'));
});
