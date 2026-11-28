<?php
// FIXTURE-RULES: NOSQL_INJ, JWT_VALIDATION_DISABLED, CORS_PERMISSIVE, INSECURE_COOKIE
use MongoDB\Client;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

function nosql_cases(Request $request)
{
    $users = (new Client())->app->users;
    $users->findOne($_POST); // EXPECT: NOSQL_INJ
    $filter = json_decode(file_get_contents('php://input'), true);
    $users->find($filter); // EXPECT: NOSQL_INJ
    $users->findOne(['user' => $_POST['user'], 'pass' => $_POST['pass']]); // EXPECT: NOSQL_INJ
    $users->find(['$where' => "this.name == '" . $_GET['name'] . "'"]); // EXPECT: NOSQL_INJ
    $users->deleteMany(['owner' => $request->input('owner')]); // EXPECT: NOSQL_INJ
    $users->findOne(['user' => (string) $_POST['user']]); // SAFE: cast to string
    $users->find(['status' => 'active']); // SAFE: constant filter
    $id = (int) $_GET['id'];
    $users->findOne(['_id' => $id]); // SAFE: int
}

function jwt_cases($token, $key)
{
    $a = JWT::decode($token, $key, ['HS256', 'none']); // EXPECT: JWT_VALIDATION_DISABLED
    $b = JWT::decode($token, new Key($key, 'none')); // EXPECT: JWT_VALIDATION_DISABLED
    $c = JWT::decode($token, new Key($key, 'HS256')); // SAFE
}

function cors_cases()
{
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Allow-Origin: *'); // EXPECT: CORS_PERMISSIVE
    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']); // EXPECT: CORS_PERMISSIVE
    $origin = $_SERVER['HTTP_ORIGIN'];
    if (in_array($origin, ['https://app.example.com'], true)) {
        header('Access-Control-Allow-Origin: ' . $origin); // SAFE: allow-list
    }
    header('Access-Control-Allow-Origin: https://app.example.com'); // SAFE: fixed origin
}

function cookie_cases($sid)
{
    setcookie('session_id', $sid, time() + 3600, '/', '', false, true); // EXPECT: INSECURE_COOKIE
    setcookie('auth_token', $sid, ['secure' => true, 'httponly' => false]); // EXPECT: INSECURE_COOKIE
    session_set_cookie_params(['lifetime' => 0, 'secure' => false]); // EXPECT: INSECURE_COOKIE
    setcookie('theme', 'dark', ['httponly' => false, 'secure' => true]); // SAFE: not an auth cookie
    setcookie('session_id', $sid, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']); // SAFE
    setcookie('lang', 'en'); // EXPECT: INSECURE_COOKIE (low: flags omitted)
    session_set_cookie_params(['lifetime' => 0, 'httponly' => true]); // EXPECT: INSECURE_COOKIE (low: no secure)
    setcookie('session_id', '', time() - 3600); // SAFE: deletion
}
