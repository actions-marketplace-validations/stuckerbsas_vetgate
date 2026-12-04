<?php

use App\Http\Controllers\ReportsController;
use Illuminate\Support\Facades\Route;

Route::middleware(['auth'])->group(function () {
    Route::get('/admin/reports', [ReportsController::class, 'index']);
    Route::get('/admin/reports/{id}', [ReportsController::class, 'show']);
});
