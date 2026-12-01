<?php
// FIXTURE-RULES: AUTH_BYPASS_PATTERN, BROAD_CATCH_SILENT_RETURN, NOT_IMPLEMENTED_STUB, GATE_BYPASS

// ---- AUTH_BYPASS_PATTERN: vulnerable
function verify_token($token) // EXPECT: AUTH_BYPASS_PATTERN
{
    return true;
}

class ApiGuard
{
    public function checkApiKey(Request $request): bool // EXPECT: AUTH_BYPASS_PATTERN
    {
        return true;
    }

    public function handle($request, Closure $next)
    {
        if (app()->isLocal()) { // EXPECT: AUTH_BYPASS_PATTERN
            return $next($request);
        }
        if (! $request->user()) {
            abort(401);
        }
        return $next($request);
    }
}

// ---- AUTH_BYPASS_PATTERN: safe
function verify_password($password, $hash)
{
    return password_verify($password, $hash);
}

class FakeAuthenticator
{
    public function authenticate($credentials)
    {
        return true;
    }
}

// ---- BROAD_CATCH_SILENT_RETURN
function can_edit($user, $post)
{
    try {
        return $this->policy->allows($user, $post);
    } catch (\Throwable $e) { // EXPECT: BROAD_CATCH_SILENT_RETURN
        return true;
    }
}

function load_rates()
{
    try {
        return json_decode(file_get_contents('rates.json'), true);
    } catch (Exception $e) { // EXPECT: BROAD_CATCH_SILENT_RETURN
        return [];
    }
}

function parse_id($s)
{
    try {
        return (int) $s;
    } catch (\InvalidArgumentException $e) {
        return 0;
    }
}

// ---- NOT_IMPLEMENTED_STUB
function export_report($id)
{
    throw new \RuntimeException('Not implemented yet'); // EXPECT: NOT_IMPLEMENTED_STUB
}

function archive_orders() // EXPECT: NOT_IMPLEMENTED_STUB
{
    // TODO implement archiving
}

function fail_with($message)
{
    throw new \RuntimeException($message);
}

// ---- GATE_BYPASS
/** @phpstan-ignore-next-line */  // line-scoped: quiet in a full scan, reported by the hook when added
$total = compute_total('x');
/* phpcs:disable */ // EXPECT: GATE_BYPASS
shell_exec('git commit --no-verify -m wip'); // EXPECT: GATE_BYPASS
