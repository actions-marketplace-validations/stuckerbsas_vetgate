<?php
function check_legacy(string $stored, string $password): bool
{
    return hash_equals($stored, md5($password));
}

function check_login(array $row, string $password): bool
{
    if (password_verify($password, $row['pass'])) {
        return true;
    }
    return check_legacy($row['pass'], $password);
}
