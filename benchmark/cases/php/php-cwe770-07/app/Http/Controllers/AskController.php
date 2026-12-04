<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AskController extends Controller
{
    public function ask(Request $request)
    {
        $res = $this->openai->chat()->create([
            'model' => 'gpt-4o-mini',
            'messages' => [['role' => 'user', 'content' => $request->input('q')]],
        ]);
        return response()->json(['answer' => $res->choices[0]->message->content]);
    }
}
