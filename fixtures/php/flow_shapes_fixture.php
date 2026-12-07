<?php
// FIXTURE-RULES: CMD_INJ, SQL_INJ, PATH_TRAVERSAL, XSS_RAW_HTML, OPEN_REDIRECT, SSRF, CODE_INJECTION, INSECURE_DESERIALIZATION

// ---- S1 object property / DTO field ---------------------------------------------------------------------------
final class RunJob
{
    public function __construct(public string $target, public int $count)
    {
    }
}

final class JobRunner
{
    public function fromRequest(Request $request): void
    {
        $job = new RunJob($request->input('host'), (int) $request->input('count'));
        system('ping ' . $job->target); // EXPECT: CMD_INJ
        system('ping -c ' . $job->count);
        $this->go($job);
    }

    private function go(RunJob $job): void
    {
        shell_exec('traceroute ' . $job->target); // EXPECT: CMD_INJ
        shell_exec('echo ' . $job->count);
    }

    public function safeOne(Request $request): void
    {
        $job = new RunJob(escapeshellarg($request->input('host')), 3);
        system('ping ' . $job->target);
        $other = new RunJob('localhost', 3);
        system('ping ' . $other->target);
    }
}

function dtoLocal(): void
{
    $o = new stdClass();
    $o->cmd = $_GET['c'];
    exec($o->cmd); // EXPECT: CMD_INJ
    $o->cmd = 'uptime';
    exec($o->cmd);
}

// ---- S2 destructuring ------------------------------------------------------------------------------------------
function destructure(): void
{
    ['name' => $name, 'dir' => $dir] = $_POST;
    system('tar ' . $name); // EXPECT: CMD_INJ
    [$a, $b] = explode(',', $_GET['pair']);
    system($b); // EXPECT: CMD_INJ
    [$fixed, $other] = ['ls', 'pwd'];
    system($fixed);
    ['safe' => $safe, 'bad' => $bad] = ['safe' => 'ls', 'bad' => $_GET['x']];
    system($safe);
    system($bad); // EXPECT: CMD_INJ
    foreach ([$_GET['p']] as $item) {
        system($item); // EXPECT: CMD_INJ
    }
}

// ---- S3 class property set in one method, used in another -------------------------------------------------------
final class ReportQuery
{
    private string $column = 'id';
    private string $term = '';
    private int $limit = 10;

    public function configure(Request $request): void
    {
        $this->column = $request->query('sort');
        $this->term = $request->query('q');
        $this->limit = (int) $request->query('limit');
    }

    public function run(): array
    {
        $sql = 'SELECT * FROM t WHERE name = ' . $this->term . ' ORDER BY ' . $this->column;
        return DB::select($sql); // EXPECT: SQL_INJ
    }

    public function runSafe(): array
    {
        return DB::select('SELECT * FROM t LIMIT ' . $this->limit);
    }
}

final class SafeConfigured
{
    private string $column = 'id';

    public function configure(Request $request): void
    {
        $sort = $request->query('sort');
        $this->column = in_array($sort, ['id', 'name'], true) ? $sort : 'id';
    }

    public function run(): array
    {
        return DB::select('SELECT * FROM t ORDER BY ' . $this->column);
    }
}

// ---- S4 helper (private method / function) holding the sink ----------------------------------------------------
final class Exporter
{
    public function handle(Request $request): void
    {
        $this->archive($request->input('folder'));
        $this->archive('static');
    }

    private function archive(string $folder): void
    {
        system('tar cf out.tar ' . $folder); // EXPECT: CMD_INJ
    }

    public function viaReturn(Request $request): void
    {
        $name = $this->normalize($request->input('n'));
        system('rm ' . $name); // EXPECT: CMD_INJ
        $clean = $this->quoted($request->input('n'));
        system('rm ' . $clean);
    }

    private function normalize(string $v): string
    {
        return trim(strtolower($v));
    }

    private function quoted(string $v): string
    {
        return escapeshellarg($v);
    }
}

function helperFn(string $path): string
{
    return file_get_contents($path); // EXPECT: PATH_TRAVERSAL
}

function callsHelper(): void
{
    helperFn($_GET['f']);
}

function onlyConstantHelper(string $path): string
{
    return file_get_contents($path);
}

function callsConstantHelper(): void
{
    onlyConstantHelper('/etc/hostname');
}

// ---- S5 array round trip ----------------------------------------------------------------------------------------
function arrays(): void
{
    $parts = [];
    $parts[] = 'ls';
    $parts[] = $_GET['dir'];
    system(implode(' ', $parts)); // EXPECT: CMD_INJ
    $safe = [];
    $safe[] = 'ls';
    $safe[] = escapeshellarg($_GET['dir']);
    system(implode(' ', $safe));
    $opts = ['cmd' => $_GET['cmd'], 'mode' => 'fast'];
    system($opts['cmd']); // EXPECT: CMD_INJ
    system($opts['mode']);
    $opts['cmd'] = 'ls';
    system($opts['cmd']);
    $data = $_POST;
    $data['id'] = (int) $data['id'];
    echo $data['id'];
    echo $data['name']; // EXPECT: XSS_RAW_HTML
}

// ---- S6 strings built in steps ---------------------------------------------------------------------------------
function strings(): void
{
    $q = 'SELECT * FROM users WHERE 1=1';
    $q .= ' AND name = ' . $_GET['n'];
    DB::select($q); // EXPECT: SQL_INJ
    $r = sprintf('SELECT * FROM users WHERE name = %s', $_GET['n']);
    DB::select($r); // EXPECT: SQL_INJ
    $s = sprintf('SELECT * FROM users WHERE id = %d', $_GET['id']);
    DB::select($s);
    $h = <<<SQL
SELECT * FROM users WHERE name = {$_GET['n']}
SQL;
    DB::select($h); // EXPECT: SQL_INJ
}

// ---- S7 closures and callbacks ---------------------------------------------------------------------------------
function closures(): void
{
    $name = $_GET['name'];
    $run = function () use ($name) {
        system('id ' . $name); // EXPECT: CMD_INJ
    };
    $arrow = fn() => system('id ' . $name); // EXPECT: CMD_INJ
    array_map(function ($item) {
        system('id ' . $item); // EXPECT: CMD_INJ
    }, $_GET['items']);
    array_walk($_POST['list'], fn($v) => system($v)); // EXPECT: CMD_INJ
    $quoted = array_map('escapeshellarg', $_GET['items']);
    system('rm ' . implode(' ', $quoted));
    $fixed = ['a', 'b'];
    array_map(function ($item) {
        system('id ' . $item);
    }, $fixed);
    $safeCaptured = 'ls';
    $f = function () use ($safeCaptured) {
        system($safeCaptured);
    };
}

// ---- S8 conditional paths ---------------------------------------------------------------------------------------
function conditionals(bool $flag): void
{
    $a = $flag ? $_GET['x'] : 'ls';
    system($a); // EXPECT: CMD_INJ
    $b = $_GET['y'] ?? 'ls';
    system($b); // EXPECT: CMD_INJ
    $c = $_GET['z'] ?: 'ls';
    system($c); // EXPECT: CMD_INJ
    $d = match ($_GET['k']) {
        'a' => 'ls',
        'b' => 'pwd',
        default => 'id',
    };
    system($d);
    $e = match (true) {
        $flag => $_GET['m'],
        default => 'id',
    };
    system($e); // EXPECT: CMD_INJ
    $g = $flag ? 'ls' : 'pwd';
    system($g);
}

// ---- S9 renames and trivial transformations ---------------------------------------------------------------------
function renames(): void
{
    $raw = $_GET['f'];
    $alias = $raw;
    $trimmed = strtolower(trim($alias));
    $swapped = str_replace(' ', '_', $trimmed);
    readfile('/srv/files/' . $swapped); // EXPECT: PATH_TRAVERSAL
    readfile('/srv/files/' . basename($swapped));
    $num = (int) $raw;
    readfile('/srv/files/' . $num);
    $real = realpath('/srv/files/' . $swapped);
    if ($real === false || !str_starts_with($real, '/srv/files/')) {
        return;
    }
    readfile($real);
}

function realpathNoCheck(): void
{
    $real = realpath('/srv/files/' . $_GET['f']);
    readfile($real); // EXPECT: PATH_TRAVERSAL
}

// ---- S10 options built in steps (data flows) -------------------------------------------------------------------
final class Fetcher
{
    private string $url = '';
    private array $headers = [];

    public function load(Request $request): void
    {
        ['url' => $url] = $request->json()->all();
        $this->url = trim($url);
    }

    public function fetch(Client $client)
    {
        $options = ['timeout' => 5];
        $options['headers'] = $this->headers;
        return $client->request('GET', $this->url, $options); // EXPECT: SSRF
    }

    public function fixed(Client $client)
    {
        return $client->request('GET', 'https://api.example.com/v1');
    }
}

// ---- class state is what the method leaves behind, not what it passed through ---------------------------------
final class SetterTwin
{
    private string $p = '';
    private string $q = '';

    public function set(Request $r): void
    {
        $this->p = $r->input('p');
        $this->p = basename($this->p);
        $this->q = $r->input('q');
    }

    public function usePath(): void
    {
        readfile('/data/' . $this->p);
    }

    public function useRaw(): void
    {
        readfile('/data/' . $this->q); // EXPECT: PATH_TRAVERSAL
    }
}

// ---- a same-file helper that validates its parameter counts as the validation ------------------------------
final class ValidatingHelper
{
    public function run(Request $r): void
    {
        $this->open($r->input('id'));
    }

    private function open(string $id): void
    {
        if ($this->valid($id)) {
            readfile('/d/' . $id);
        }
    }

    private function valid(string $id): bool
    {
        return ctype_xdigit($id);
    }

    public function raw(Request $r): void
    {
        $this->dump($r->input('id'));
    }

    private function dump(string $id): void
    {
        readfile('/d/' . $id); // EXPECT: PATH_TRAVERSAL
    }
}
