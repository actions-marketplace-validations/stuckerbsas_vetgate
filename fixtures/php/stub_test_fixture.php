<?php
// FIXTURE-RULES: TEST_STUB_LEAK

$password = 'changeme'; // EXPECT: TEST_STUB_LEAK
$config = ['api_key' => 'dummy']; // EXPECT: TEST_STUB_LEAK
$password = getenv('APP_PASSWORD'); // SAFE
$title = 'test'; // SAFE: not a credential name
$token = 'a8f3k2m9q7'; // SAFE: not a placeholder value (HARDCODED_SECRET territory)

class FakeAuth
{
    private $secret = 'fake-secret'; // EXPECT: TEST_STUB_LEAK
}
