<?php
use Illuminate\Support\Facades\Route;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
Route::post('/profile', [ProfileController::class, 'update'])->withoutMiddleware(VerifyCsrfToken::class);
