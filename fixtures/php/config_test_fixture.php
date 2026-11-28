<?php
// FIXTURE-RULES: HARDCODED_SECRET, WEAK_CRYPTO, INSECURE_RANDOM, LOG_SENSITIVE_DATA, PAID_API_UNBOUNDED

define('API_KEY', 'q8Zr2LmP0vX7tKw3'); // EXPECT: HARDCODED_SECRET
define('API_KEY_FROM_ENV', getenv('API_KEY')); // SAFE
$config = [
    'password' => 'Pr0dDbPa55w0rd!', // EXPECT: HARDCODED_SECRET
    'secret' => env('APP_SECRET'), // SAFE: from env
    'api_key' => 'changeme', // SAFE: placeholder
];

class Settings
{
    private $clientSecret = 'not-a-real-secret-value-123'; // EXPECT: HARDCODED_SECRET
    const SECRET = 'Zx9QwErTy7UiOp3A'; // EXPECT: HARDCODED_SECRET
}

function register($user, $password)
{
    $hash = md5($password); // EXPECT: WEAK_CRYPTO
    $ok = password_hash($password, PASSWORD_DEFAULT); // SAFE
    $etag = md5($user->updated_at); // SAFE: not a password
    $token = mt_rand(); // EXPECT: INSECURE_RANDOM
    $resetToken = bin2hex(random_bytes(32)); // SAFE
    $delay = rand(1, 5); // SAFE: not security
    error_log("login for $user with $password"); // EXPECT: LOG_SENSITIVE_DATA
    Log::info('user signed in', ['user' => $user->id]); // SAFE
    return $hash . $ok . $etag . $token . $resetToken . $delay;
}

function geocode_all(array $addresses)
{
    foreach ($addresses as $a) {
        $r = file_get_contents('https://maps.googleapis.com/maps/api/geocode/json?address=' . urlencode($a)); // EXPECT: PAID_API_UNBOUNDED
    }
    return file_get_contents('https://maps.googleapis.com/maps/api/geocode/json?address=x'); // SAFE: single call
}
