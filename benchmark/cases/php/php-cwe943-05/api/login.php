<?php
use MongoDB\Client;

$users = (new Client())->app->users;
$user = $users->findOne([
    'username' => (string) $_POST['username'],
    'status' => 'active',
]);
echo $user ? 'found' : 'missing';
