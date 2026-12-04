<?php

namespace App\Services;

class Summarizer
{
    public function summarizeAll(array $articles): array
    {
        $out = [];
        foreach ($articles as $article) {
            $res = $this->openai->chat()->create([
                'model' => 'gpt-4o-mini',
                'messages' => [['role' => 'user', 'content' => 'Summarize: ' . $article['body']]],
            ]);
            $out[$article['id']] = $res->choices[0]->message->content;
        }
        return $out;
    }
}
