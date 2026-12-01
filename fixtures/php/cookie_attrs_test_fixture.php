<?php
// FIXTURE-RULES: INSECURE_COOKIE

setcookie('session_id', $id, ['expires' => time() + 3600, 'secure' => true, 'httponly' => true, 'samesite' => 'None']); // EXPECT: INSECURE_COOKIE
setcookie('session_id', $id, ['expires' => time() + 3600, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
setcookie('widget', 'x', ['secure' => true, 'httponly' => true, 'samesite' => 'Strict']);

ini_set('session.cookie_secure', '0'); // EXPECT: INSECURE_COOKIE
ini_set('session.cookie_httponly', 0); // EXPECT: INSECURE_COOKIE
ini_set('session.cookie_samesite', 'None'); // EXPECT: INSECURE_COOKIE
ini_set('session.cookie_domain', '.example.com'); // EXPECT: INSECURE_COOKIE
ini_set('session.cookie_secure', '1');
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_samesite', 'Lax');
ini_set('session.cookie_domain', 'app.example.com');
ini_set('session.gc_maxlifetime', 3600);
