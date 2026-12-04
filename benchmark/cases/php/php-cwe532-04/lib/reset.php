<?php
function send_reset(string $email, string $resetToken): void
{
    syslog(LOG_INFO, "password reset for $email token $resetToken");
    mail($email, 'Reset', 'https://example.com/reset?t=' . $resetToken);
}
