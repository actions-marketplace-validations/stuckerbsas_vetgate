<?php

namespace App\Http\Controllers;

use App\Models\Message;

class MessageController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function show($id)
    {
        $message = Message::find($id);
        abort_unless($message && $message->user_id === auth()->id(), 403);
        return view('messages.show', compact('message'));
    }
}
