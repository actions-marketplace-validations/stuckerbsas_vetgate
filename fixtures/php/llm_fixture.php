<?php
// FIXTURE-RULES: LLM_OUTPUT_TO_SINK
use OpenAI\Client;

function run_ai_command($client, $task)
{
    $result = $client->chat()->create(['model' => 'gpt-4o', 'messages' => [['role' => 'user', 'content' => $task]]]);
    $cmd = $result->choices[0]->message->content;
    return shell_exec($cmd); // EXPECT: LLM_OUTPUT_TO_SINK
}

function ai_report($client, $pdo, $question)
{
    $result = $client->chat()->create(['model' => 'gpt-4o', 'messages' => []]);
    $sql = $result->choices[0]->message->content;
    return $pdo->query($sql); // EXPECT: LLM_OUTPUT_TO_SINK
}

// ---- safe
function ai_store($client, $pdo, $question)
{
    $result = $client->chat()->create(['model' => 'gpt-4o', 'messages' => []]);
    $answer = $result->choices[0]->message->content;
    $stmt = $pdo->prepare('INSERT INTO answers (body) VALUES (?)');
    $stmt->execute([$answer]);
}
