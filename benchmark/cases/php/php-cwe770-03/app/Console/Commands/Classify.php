<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;

class Classify extends Command
{
    protected $signature = 'tickets:classify';

    public function handle()
    {
        $tickets = Ticket::whereNull('label')->get();
        for ($i = 0; $i < count($tickets); $i++) {
            $r = $this->anthropic->messages()->create([
                'model' => 'claude-3-5-haiku-latest',
                'max_tokens' => 50,
                'messages' => [['role' => 'user', 'content' => $tickets[$i]->subject]],
            ]);
            $tickets[$i]->update(['label' => $r->content[0]->text]);
        }
    }
}
