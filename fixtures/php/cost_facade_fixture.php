<?php
// FIXTURE-RULES: PAID_API_UNBOUNDED
// The Laravel facade `OpenAI::chat()->create()` is a paid call like `$client->chat()->create()`.

use OpenAI\Laravel\Facades\OpenAI;

class TicketSummarizer
{
    // ---- bad: facade call per ticket in an uncapped foreach
    public function summarizeAll(array $tickets): void
    {
        foreach ($tickets as $ticket) {
            $result = OpenAI::chat()->create([ // EXPECT: PAID_API_UNBOUNDED
                'model' => 'gpt-4o',
                'messages' => [['role' => 'user', 'content' => $ticket->body]],
            ]);
            $ticket->summary = $result->choices[0]->message->content;
            $ticket->save();
        }
    }

    // ---- good: one facade call, not in a loop
    public function summarizeOne($ticket): string
    {
        $result = OpenAI::chat()->create([
            'model' => 'gpt-4o',
            'messages' => [['role' => 'user', 'content' => $ticket->body]],
        ]);
        return $result->choices[0]->message->content;
    }
}
