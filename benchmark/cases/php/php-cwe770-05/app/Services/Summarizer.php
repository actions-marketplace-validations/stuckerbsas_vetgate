<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;

class Summarizer
{
    public function summarizeAll(array $articles): array
    {
        $out = [];
        foreach ($articles as $article) {
            $out[$article['id']] = Cache::remember('sum:' . $article['id'], 86400, function () use ($article) {
                $res = $this->openai->chat()->create([
                    'model' => 'gpt-4o-mini',
                    'messages' => [['role' => 'user', 'content' => 'Summarize: ' . $article['body']]],
                ]);
                return $res->choices[0]->message->content;
            });
        }
        return $out;
    }
}
