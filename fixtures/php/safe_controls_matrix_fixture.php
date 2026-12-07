<?php
use MongoDB\Collection;
// FIXTURE-RULES: CMD_INJ, LDAP_INJ, NOSQL_INJ, OPEN_REDIRECT, PATH_TRAVERSAL, REGEX_INJECTION, SQL_INJ, SSRF, XSS_RAW_HTML

// Generated matrix: sink class x storage shape x control. Each vulnerable case has safe twins, one per control.

final class Box
{
    public function __construct(public string $value)
    {
    }
}

final class MatrixSql
{
    private string $v = '';
    private $link;
    private $coll;

    public function sql_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        DB::select('SELECT * FROM t WHERE id = ' . $this->v); // EXPECT: SQL_INJ
    }

    public function sql_prop_clean_store(Request $request)
    {
        $this->v = (int) $request->input('x');
        DB::select('SELECT * FROM t WHERE id = ' . $this->v);
    }

    public function sql_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        DB::select('SELECT * FROM t WHERE id = ' . $this->v);
    }

    public function sql_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            DB::select('SELECT * FROM t WHERE id = ' . $this->v);
        }
    }

    public function sql_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        DB::select('SELECT * FROM t WHERE id = ' . $this->v);
    }

    public function sql_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!ctype_digit($this->v)) {
            return null;
        }
        DB::select('SELECT * FROM t WHERE id = ' . $this->v);
    }

    public function sql_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        DB::select('SELECT * FROM t WHERE id = ' . $a['k']); // EXPECT: SQL_INJ
    }

    public function sql_arr_clean_store(Request $request)
    {
        $a = ['k' => (int) $request->input('x')];
        DB::select('SELECT * FROM t WHERE id = ' . $a['k']);
    }

    public function sql_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        DB::select('SELECT * FROM t WHERE id = ' . $a['k']);
    }

    public function sql_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            DB::select('SELECT * FROM t WHERE id = ' . $a['k']);
        }
    }

    public function sql_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        DB::select('SELECT * FROM t WHERE id = ' . $a['k']);
    }

    public function sql_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!ctype_digit($a['k'])) {
            return null;
        }
        DB::select('SELECT * FROM t WHERE id = ' . $a['k']);
    }

    public function sql_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        DB::select('SELECT * FROM t WHERE id = ' . $d->value); // EXPECT: SQL_INJ
    }

    public function sql_dto_clean_store(Request $request)
    {
        $d = new Box((int) $request->input('x'));
        DB::select('SELECT * FROM t WHERE id = ' . $d->value);
    }

    public function sql_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        DB::select('SELECT * FROM t WHERE id = ' . $d->value);
    }

    public function sql_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            DB::select('SELECT * FROM t WHERE id = ' . $d->value);
        }
    }

    public function sql_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        DB::select('SELECT * FROM t WHERE id = ' . $d->value);
    }

    public function sql_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!ctype_digit($d->value)) {
            return null;
        }
        DB::select('SELECT * FROM t WHERE id = ' . $d->value);
    }

    private function clean($x)
    {
        return (int) $x;
    }

    private function ok($x): bool
    {
        return ctype_digit($x);
    }

    private function assertOk($x): void
    {
        if (!ctype_digit($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixCmd
{
    private string $v = '';
    private $link;
    private $coll;

    public function cmd_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        shell_exec('ls ' . $this->v); // EXPECT: CMD_INJ
    }

    public function cmd_prop_clean_store(Request $request)
    {
        $this->v = escapeshellarg($request->input('x'));
        shell_exec('ls ' . $this->v);
    }

    public function cmd_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        shell_exec('ls ' . $this->v);
    }

    public function cmd_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            shell_exec('ls ' . $this->v);
        }
    }

    public function cmd_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        shell_exec('ls ' . $this->v);
    }

    public function cmd_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!ctype_alnum($this->v)) {
            return null;
        }
        shell_exec('ls ' . $this->v);
    }

    public function cmd_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        shell_exec('ls ' . $a['k']); // EXPECT: CMD_INJ
    }

    public function cmd_arr_clean_store(Request $request)
    {
        $a = ['k' => escapeshellarg($request->input('x'))];
        shell_exec('ls ' . $a['k']);
    }

    public function cmd_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        shell_exec('ls ' . $a['k']);
    }

    public function cmd_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            shell_exec('ls ' . $a['k']);
        }
    }

    public function cmd_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        shell_exec('ls ' . $a['k']);
    }

    public function cmd_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!ctype_alnum($a['k'])) {
            return null;
        }
        shell_exec('ls ' . $a['k']);
    }

    public function cmd_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        shell_exec('ls ' . $d->value); // EXPECT: CMD_INJ
    }

    public function cmd_dto_clean_store(Request $request)
    {
        $d = new Box(escapeshellarg($request->input('x')));
        shell_exec('ls ' . $d->value);
    }

    public function cmd_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        shell_exec('ls ' . $d->value);
    }

    public function cmd_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            shell_exec('ls ' . $d->value);
        }
    }

    public function cmd_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        shell_exec('ls ' . $d->value);
    }

    public function cmd_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!ctype_alnum($d->value)) {
            return null;
        }
        shell_exec('ls ' . $d->value);
    }

    private function clean($x)
    {
        return escapeshellarg($x);
    }

    private function ok($x): bool
    {
        return ctype_alnum($x);
    }

    private function assertOk($x): void
    {
        if (!ctype_alnum($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixPath
{
    private string $v = '';
    private $link;
    private $coll;

    public function path_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        readfile('/data/' . $this->v); // EXPECT: PATH_TRAVERSAL
    }

    public function path_prop_clean_store(Request $request)
    {
        $this->v = basename($request->input('x'));
        readfile('/data/' . $this->v);
    }

    public function path_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        readfile('/data/' . $this->v);
    }

    public function path_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            readfile('/data/' . $this->v);
        }
    }

    public function path_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        readfile('/data/' . $this->v);
    }

    public function path_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!ctype_alnum($this->v)) {
            return null;
        }
        readfile('/data/' . $this->v);
    }

    public function path_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        readfile('/data/' . $a['k']); // EXPECT: PATH_TRAVERSAL
    }

    public function path_arr_clean_store(Request $request)
    {
        $a = ['k' => basename($request->input('x'))];
        readfile('/data/' . $a['k']);
    }

    public function path_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        readfile('/data/' . $a['k']);
    }

    public function path_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            readfile('/data/' . $a['k']);
        }
    }

    public function path_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        readfile('/data/' . $a['k']);
    }

    public function path_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!ctype_alnum($a['k'])) {
            return null;
        }
        readfile('/data/' . $a['k']);
    }

    public function path_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        readfile('/data/' . $d->value); // EXPECT: PATH_TRAVERSAL
    }

    public function path_dto_clean_store(Request $request)
    {
        $d = new Box(basename($request->input('x')));
        readfile('/data/' . $d->value);
    }

    public function path_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        readfile('/data/' . $d->value);
    }

    public function path_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            readfile('/data/' . $d->value);
        }
    }

    public function path_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        readfile('/data/' . $d->value);
    }

    public function path_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!ctype_alnum($d->value)) {
            return null;
        }
        readfile('/data/' . $d->value);
    }

    private function clean($x)
    {
        return basename($x);
    }

    private function ok($x): bool
    {
        return ctype_alnum($x);
    }

    private function assertOk($x): void
    {
        if (!ctype_alnum($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixSsrf
{
    private string $v = '';
    private $link;
    private $coll;

    public function ssrf_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        Http::get($this->v); // EXPECT: SSRF
    }

    public function ssrf_prop_clean_store(Request $request)
    {
        $this->v = 'https://api.example.com/v1/' . rawurlencode($request->input('x'));
        Http::get($this->v);
    }

    public function ssrf_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        Http::get($this->v);
    }

    public function ssrf_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            Http::get($this->v);
        }
    }

    public function ssrf_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        Http::get($this->v);
    }

    public function ssrf_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!in_array(parse_url($this->v, PHP_URL_HOST), ['api.example.com'], true)) {
            return null;
        }
        Http::get($this->v);
    }

    public function ssrf_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        Http::get($a['k']); // EXPECT: SSRF
    }

    public function ssrf_arr_clean_store(Request $request)
    {
        $a = ['k' => 'https://api.example.com/v1/' . rawurlencode($request->input('x'))];
        Http::get($a['k']);
    }

    public function ssrf_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        Http::get($a['k']);
    }

    public function ssrf_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            Http::get($a['k']);
        }
    }

    public function ssrf_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        Http::get($a['k']);
    }

    public function ssrf_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!in_array(parse_url($a['k'], PHP_URL_HOST), ['api.example.com'], true)) {
            return null;
        }
        Http::get($a['k']);
    }

    public function ssrf_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        Http::get($d->value); // EXPECT: SSRF
    }

    public function ssrf_dto_clean_store(Request $request)
    {
        $d = new Box('https://api.example.com/v1/' . rawurlencode($request->input('x')));
        Http::get($d->value);
    }

    public function ssrf_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        Http::get($d->value);
    }

    public function ssrf_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            Http::get($d->value);
        }
    }

    public function ssrf_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        Http::get($d->value);
    }

    public function ssrf_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!in_array(parse_url($d->value, PHP_URL_HOST), ['api.example.com'], true)) {
            return null;
        }
        Http::get($d->value);
    }

    private function clean($x)
    {
        return 'https://api.example.com/v1/' . rawurlencode($x);
    }

    private function ok($x): bool
    {
        return in_array(parse_url($x, PHP_URL_HOST), ['api.example.com'], true);
    }

    private function assertOk($x): void
    {
        if (!in_array(parse_url($x, PHP_URL_HOST), ['api.example.com'], true)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixXss
{
    private string $v = '';
    private $link;
    private $coll;

    public function xss_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        echo $this->v; // EXPECT: XSS_RAW_HTML
    }

    public function xss_prop_clean_store(Request $request)
    {
        $this->v = htmlspecialchars($request->input('x'), ENT_QUOTES);
        echo $this->v;
    }

    public function xss_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        echo $this->v;
    }

    public function xss_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            echo $this->v;
        }
    }

    public function xss_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        echo $this->v;
    }

    public function xss_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!ctype_alnum($this->v)) {
            return null;
        }
        echo $this->v;
    }

    public function xss_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        echo $a['k']; // EXPECT: XSS_RAW_HTML
    }

    public function xss_arr_clean_store(Request $request)
    {
        $a = ['k' => htmlspecialchars($request->input('x'), ENT_QUOTES)];
        echo $a['k'];
    }

    public function xss_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        echo $a['k'];
    }

    public function xss_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            echo $a['k'];
        }
    }

    public function xss_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        echo $a['k'];
    }

    public function xss_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!ctype_alnum($a['k'])) {
            return null;
        }
        echo $a['k'];
    }

    public function xss_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        echo $d->value; // EXPECT: XSS_RAW_HTML
    }

    public function xss_dto_clean_store(Request $request)
    {
        $d = new Box(htmlspecialchars($request->input('x'), ENT_QUOTES));
        echo $d->value;
    }

    public function xss_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        echo $d->value;
    }

    public function xss_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            echo $d->value;
        }
    }

    public function xss_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        echo $d->value;
    }

    public function xss_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!ctype_alnum($d->value)) {
            return null;
        }
        echo $d->value;
    }

    private function clean($x)
    {
        return htmlspecialchars($x, ENT_QUOTES);
    }

    private function ok($x): bool
    {
        return ctype_alnum($x);
    }

    private function assertOk($x): void
    {
        if (!ctype_alnum($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixLdap
{
    private string $v = '';
    private $link;
    private $coll;

    public function ldap_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        ldap_search($this->link, 'dc=x', '(uid=' . $this->v . ')'); // EXPECT: LDAP_INJ
    }

    public function ldap_prop_clean_store(Request $request)
    {
        $this->v = ldap_escape($request->input('x'), '', LDAP_ESCAPE_FILTER);
        ldap_search($this->link, 'dc=x', '(uid=' . $this->v . ')');
    }

    public function ldap_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        ldap_search($this->link, 'dc=x', '(uid=' . $this->v . ')');
    }

    public function ldap_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            ldap_search($this->link, 'dc=x', '(uid=' . $this->v . ')');
        }
    }

    public function ldap_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        ldap_search($this->link, 'dc=x', '(uid=' . $this->v . ')');
    }

    public function ldap_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!ctype_alnum($this->v)) {
            return null;
        }
        ldap_search($this->link, 'dc=x', '(uid=' . $this->v . ')');
    }

    public function ldap_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        ldap_search($this->link, 'dc=x', '(uid=' . $a['k'] . ')'); // EXPECT: LDAP_INJ
    }

    public function ldap_arr_clean_store(Request $request)
    {
        $a = ['k' => ldap_escape($request->input('x'), '', LDAP_ESCAPE_FILTER)];
        ldap_search($this->link, 'dc=x', '(uid=' . $a['k'] . ')');
    }

    public function ldap_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        ldap_search($this->link, 'dc=x', '(uid=' . $a['k'] . ')');
    }

    public function ldap_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            ldap_search($this->link, 'dc=x', '(uid=' . $a['k'] . ')');
        }
    }

    public function ldap_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        ldap_search($this->link, 'dc=x', '(uid=' . $a['k'] . ')');
    }

    public function ldap_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!ctype_alnum($a['k'])) {
            return null;
        }
        ldap_search($this->link, 'dc=x', '(uid=' . $a['k'] . ')');
    }

    public function ldap_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        ldap_search($this->link, 'dc=x', '(uid=' . $d->value . ')'); // EXPECT: LDAP_INJ
    }

    public function ldap_dto_clean_store(Request $request)
    {
        $d = new Box(ldap_escape($request->input('x'), '', LDAP_ESCAPE_FILTER));
        ldap_search($this->link, 'dc=x', '(uid=' . $d->value . ')');
    }

    public function ldap_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        ldap_search($this->link, 'dc=x', '(uid=' . $d->value . ')');
    }

    public function ldap_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            ldap_search($this->link, 'dc=x', '(uid=' . $d->value . ')');
        }
    }

    public function ldap_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        ldap_search($this->link, 'dc=x', '(uid=' . $d->value . ')');
    }

    public function ldap_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!ctype_alnum($d->value)) {
            return null;
        }
        ldap_search($this->link, 'dc=x', '(uid=' . $d->value . ')');
    }

    private function clean($x)
    {
        return ldap_escape($x, '', LDAP_ESCAPE_FILTER);
    }

    private function ok($x): bool
    {
        return ctype_alnum($x);
    }

    private function assertOk($x): void
    {
        if (!ctype_alnum($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixRegex
{
    private string $v = '';
    private $link;
    private $coll;

    public function regex_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        preg_match('/' . $this->v . '/', 'subject'); // EXPECT: REGEX_INJECTION
    }

    public function regex_prop_clean_store(Request $request)
    {
        $this->v = preg_quote($request->input('x'), '/');
        preg_match('/' . $this->v . '/', 'subject');
    }

    public function regex_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        preg_match('/' . $this->v . '/', 'subject');
    }

    public function regex_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            preg_match('/' . $this->v . '/', 'subject');
        }
    }

    public function regex_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        preg_match('/' . $this->v . '/', 'subject');
    }

    public function regex_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!ctype_alnum($this->v)) {
            return null;
        }
        preg_match('/' . $this->v . '/', 'subject');
    }

    public function regex_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        preg_match('/' . $a['k'] . '/', 'subject'); // EXPECT: REGEX_INJECTION
    }

    public function regex_arr_clean_store(Request $request)
    {
        $a = ['k' => preg_quote($request->input('x'), '/')];
        preg_match('/' . $a['k'] . '/', 'subject');
    }

    public function regex_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        preg_match('/' . $a['k'] . '/', 'subject');
    }

    public function regex_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            preg_match('/' . $a['k'] . '/', 'subject');
        }
    }

    public function regex_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        preg_match('/' . $a['k'] . '/', 'subject');
    }

    public function regex_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!ctype_alnum($a['k'])) {
            return null;
        }
        preg_match('/' . $a['k'] . '/', 'subject');
    }

    public function regex_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        preg_match('/' . $d->value . '/', 'subject'); // EXPECT: REGEX_INJECTION
    }

    public function regex_dto_clean_store(Request $request)
    {
        $d = new Box(preg_quote($request->input('x'), '/'));
        preg_match('/' . $d->value . '/', 'subject');
    }

    public function regex_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        preg_match('/' . $d->value . '/', 'subject');
    }

    public function regex_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            preg_match('/' . $d->value . '/', 'subject');
        }
    }

    public function regex_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        preg_match('/' . $d->value . '/', 'subject');
    }

    public function regex_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!ctype_alnum($d->value)) {
            return null;
        }
        preg_match('/' . $d->value . '/', 'subject');
    }

    private function clean($x)
    {
        return preg_quote($x, '/');
    }

    private function ok($x): bool
    {
        return ctype_alnum($x);
    }

    private function assertOk($x): void
    {
        if (!ctype_alnum($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixNosql
{
    private string $v = '';
    private $link;
    private $coll;

    public function nosql_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        $this->coll->find(['user' => $this->v]); // EXPECT: NOSQL_INJ
    }

    public function nosql_prop_clean_store(Request $request)
    {
        $this->v = (string) $request->input('x');
        $this->coll->find(['user' => $this->v]);
    }

    public function nosql_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        $this->coll->find(['user' => $this->v]);
    }

    public function nosql_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            $this->coll->find(['user' => $this->v]);
        }
    }

    public function nosql_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        $this->coll->find(['user' => $this->v]);
    }

    public function nosql_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!is_string($this->v)) {
            return null;
        }
        $this->coll->find(['user' => $this->v]);
    }

    public function nosql_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->coll->find(['user' => $a['k']]); // EXPECT: NOSQL_INJ
    }

    public function nosql_arr_clean_store(Request $request)
    {
        $a = ['k' => (string) $request->input('x')];
        $this->coll->find(['user' => $a['k']]);
    }

    public function nosql_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        $this->coll->find(['user' => $a['k']]);
    }

    public function nosql_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            $this->coll->find(['user' => $a['k']]);
        }
    }

    public function nosql_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        $this->coll->find(['user' => $a['k']]);
    }

    public function nosql_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!is_string($a['k'])) {
            return null;
        }
        $this->coll->find(['user' => $a['k']]);
    }

    public function nosql_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->coll->find(['user' => $d->value]); // EXPECT: NOSQL_INJ
    }

    public function nosql_dto_clean_store(Request $request)
    {
        $d = new Box((string) $request->input('x'));
        $this->coll->find(['user' => $d->value]);
    }

    public function nosql_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        $this->coll->find(['user' => $d->value]);
    }

    public function nosql_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            $this->coll->find(['user' => $d->value]);
        }
    }

    public function nosql_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        $this->coll->find(['user' => $d->value]);
    }

    public function nosql_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!is_string($d->value)) {
            return null;
        }
        $this->coll->find(['user' => $d->value]);
    }

    private function clean($x)
    {
        return (string) $x;
    }

    private function ok($x): bool
    {
        return is_string($x);
    }

    private function assertOk($x): void
    {
        if (!is_string($x)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

final class MatrixRedirect
{
    private string $v = '';
    private $link;
    private $coll;

    public function redirect_prop_vuln(Request $request)
    {
        $this->v = $request->input('x');
        return redirect($this->v); // EXPECT: OPEN_REDIRECT
    }

    public function redirect_prop_clean_store(Request $request)
    {
        $this->v = '/' . ltrim($request->input('x'), '/');
        return redirect($this->v);
    }

    public function redirect_prop_helper_clean(Request $request)
    {
        $this->v = $this->clean($request->input('x'));
        return redirect($this->v);
    }

    public function redirect_prop_helper_bool(Request $request)
    {
        $this->v = $request->input('x');
        if ($this->ok($this->v)) {
            return redirect($this->v);
        }
    }

    public function redirect_prop_helper_throw(Request $request)
    {
        $this->v = $request->input('x');
        $this->assertOk($this->v);
        return redirect($this->v);
    }

    public function redirect_prop_early_return(Request $request)
    {
        $this->v = $request->input('x');
        if (!in_array(parse_url($this->v, PHP_URL_HOST), ['example.com'], true)) {
            return null;
        }
        return redirect($this->v);
    }

    public function redirect_arr_vuln(Request $request)
    {
        $a = ['k' => $request->input('x')];
        return redirect($a['k']); // EXPECT: OPEN_REDIRECT
    }

    public function redirect_arr_clean_store(Request $request)
    {
        $a = ['k' => '/' . ltrim($request->input('x'), '/')];
        return redirect($a['k']);
    }

    public function redirect_arr_helper_clean(Request $request)
    {
        $a = ['k' => $this->clean($request->input('x'))];
        return redirect($a['k']);
    }

    public function redirect_arr_helper_bool(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if ($this->ok($a['k'])) {
            return redirect($a['k']);
        }
    }

    public function redirect_arr_helper_throw(Request $request)
    {
        $a = ['k' => $request->input('x')];
        $this->assertOk($a['k']);
        return redirect($a['k']);
    }

    public function redirect_arr_early_return(Request $request)
    {
        $a = ['k' => $request->input('x')];
        if (!in_array(parse_url($a['k'], PHP_URL_HOST), ['example.com'], true)) {
            return null;
        }
        return redirect($a['k']);
    }

    public function redirect_dto_vuln(Request $request)
    {
        $d = new Box($request->input('x'));
        return redirect($d->value); // EXPECT: OPEN_REDIRECT
    }

    public function redirect_dto_clean_store(Request $request)
    {
        $d = new Box('/' . ltrim($request->input('x'), '/'));
        return redirect($d->value);
    }

    public function redirect_dto_helper_clean(Request $request)
    {
        $d = new Box($this->clean($request->input('x')));
        return redirect($d->value);
    }

    public function redirect_dto_helper_bool(Request $request)
    {
        $d = new Box($request->input('x'));
        if ($this->ok($d->value)) {
            return redirect($d->value);
        }
    }

    public function redirect_dto_helper_throw(Request $request)
    {
        $d = new Box($request->input('x'));
        $this->assertOk($d->value);
        return redirect($d->value);
    }

    public function redirect_dto_early_return(Request $request)
    {
        $d = new Box($request->input('x'));
        if (!in_array(parse_url($d->value, PHP_URL_HOST), ['example.com'], true)) {
            return null;
        }
        return redirect($d->value);
    }

    private function clean($x)
    {
        return '/' . ltrim($x, '/');
    }

    private function ok($x): bool
    {
        return in_array(parse_url($x, PHP_URL_HOST), ['example.com'], true);
    }

    private function assertOk($x): void
    {
        if (!in_array(parse_url($x, PHP_URL_HOST), ['example.com'], true)) {
            throw new InvalidArgumentException('bad value');
        }
    }
}

