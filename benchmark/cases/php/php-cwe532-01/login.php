<?php
function attempt(string $user, string $password): bool
{
    $ok = verify_credentials($user, $password);
    if (!$ok) {
        error_log("Login failed for $user password=$password");
    }
    return $ok;
}
