<?php

namespace App\Jobs;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\RateLimiter;

class Translate
{
    public function handle(array $queue)
    {
        foreach ($queue as $row) {
            $ran = RateLimiter::attempt('translate', 20, function () use ($row) {
                return Http::post('https://api.openai.com/v1/chat/completions', [
                    'model' => 'gpt-4o-mini',
                    'messages' => [['role' => 'user', 'content' => $row['text']]],
                ])->body();
            });
            if (!$ran) {
                break;
            }
        }
    }
}
