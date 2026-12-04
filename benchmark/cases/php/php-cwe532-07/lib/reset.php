<?php
function note_reset(int $userId): void
{
    error_log('password reset requested for user id ' . $userId);
}
