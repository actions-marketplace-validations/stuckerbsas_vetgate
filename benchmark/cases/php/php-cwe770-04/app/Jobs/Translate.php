<?php

namespace App\Jobs;

use Illuminate\Support\Facades\Http;

class Translate
{
    public function handle(array $queue)
    {
        while ($row = array_shift($queue)) {
            $res = Http::withToken(config('services.openai.key'))
                ->post('https://api.openai.com/v1/chat/completions', [
                    'model' => 'gpt-4o-mini',
                    'messages' => [['role' => 'user', 'content' => 'Translate: ' . $row['text']]],
                ]);
            file_put_contents('/tmp/out_' . $row['id'], $res->body());
        }
    }
}
