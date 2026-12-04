<?php
function new_user_record(string $email): array
{
    $salt = mt_rand();
    return ['email' => $email, 'salt' => $salt, 'created' => time()];
}
