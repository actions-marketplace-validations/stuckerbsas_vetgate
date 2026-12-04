<?php

use App\Models\Message;
use Illuminate\Support\Facades\Route;

Route::get('/messages/{id}', function ($id) {
    $message = Message::find($id);
    return view('messages.show', compact('message'));
})->middleware('auth');
