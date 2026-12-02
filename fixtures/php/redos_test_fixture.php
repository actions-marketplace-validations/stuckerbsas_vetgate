<?php
// FIXTURE-RULES: REDOS, REGEX_INJECTION

const NAME_PATTERN = '/^(\w+\s?)*$/';
const VERSION_PATTERN = '/^(\d+\.)+\d+$/';

class Validator
{
    const SLUG = '/^([a-z]+\.?)+@/i';
    const SAFE_SLUG = '/^[a-z0-9]+(?:-[a-z0-9]+)*$/';
}

function redos_on_request()
{
    preg_match('/^(a+)+$/', $_GET['q']); // EXPECT: REDOS
    preg_match(NAME_PATTERN, $_POST['name']); // EXPECT: REDOS
    preg_match(Validator::SLUG, $_GET['mail']); // EXPECT: REDOS
    $re = '#^"(?:[^"\\\\]+|\\\\.)*"$#';
    preg_match($re, $_REQUEST['text']); // EXPECT: REDOS
    preg_match("/^(a|aa)+$/", $_GET['code']); // EXPECT: REDOS
    preg_match('/^.*.*x/', $_GET['q']); // EXPECT: REDOS
}

function redos_safe(Request $request)
{
    preg_match(VERSION_PATTERN, $_GET['v']);                 // SAFE: mandatory separator
    preg_match(Validator::SAFE_SLUG, $_GET['slug']);          // SAFE: linear
    preg_match('/^(?>a+)+$/', $_GET['q']);                    // SAFE: atomic group
    preg_match('/^(a++)+$/', $_GET['q']);                     // SAFE: possessive
    preg_match(NAME_PATTERN, 'constant text');                // SAFE: own data
    $text = str_repeat('a', 10);
    preg_match(NAME_PATTERN, $text);                          // SAFE: own data
    preg_match('/^\d+$/', $_GET['id']);                       // SAFE: single repeat
}

function redos_unknown_caller($input)
{
    return preg_match(NAME_PATTERN, $input); // EXPECT: REDOS
}

function regex_from_request()
{
    preg_match('/' . $_GET['q'] . '/', 'haystack'); // EXPECT: REGEX_INJECTION
    $p = $_GET['pattern'];
    preg_replace($p, 'x', 'haystack'); // EXPECT: REGEX_INJECTION
    preg_match('/' . preg_quote($_GET['q'], '/') . '/i', 'haystack'); // SAFE: quoted
    $q = preg_quote($_GET['name'], '/');
    preg_match("/^$q/", 'haystack'); // SAFE: quoted earlier
}
