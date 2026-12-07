<?php
// FIXTURE-RULES: CMD_INJ, SQL_INJ, PATH_TRAVERSAL, XSS_RAW_HTML, OPEN_REDIRECT, SSRF, CODE_INJECTION, INSECURE_DESERIALIZATION, REGEX_INJECTION, LDAP_INJ, INSECURE_RANDOM, CERT_VALIDATION_DISABLED

// Sinks of the common stacks, with the request data arriving through a request object.

final class SqlStacks
{
    public function doctrine(Request $request, Connection $conn, $em): void
    {
        $id = $request->query->get('id');
        $conn->executeQuery('SELECT * FROM t WHERE id = ' . $id); // EXPECT: SQL_INJ
        $conn->executeStatement("DELETE FROM t WHERE id = $id"); // EXPECT: SQL_INJ
        $conn->fetchAllAssociative('SELECT * FROM t WHERE n = ' . $id); // EXPECT: SQL_INJ
        $conn->executeQuery('SELECT * FROM t WHERE id = :id', ['id' => $id]);
        $conn->fetchAllAssociative('SELECT * FROM t WHERE id = ?', [$id]);
        $em->createQuery('SELECT u FROM User u WHERE u.name = ' . $id); // EXPECT: SQL_INJ
        $em->createQuery('SELECT u FROM User u WHERE u.id = :id')->setParameter('id', $id);
    }

    public function wordpress(WP_REST_Request $request): void
    {
        global $wpdb;
        $term = $request->get_param('term');
        $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title = '$term'"); // EXPECT: SQL_INJ
        $wpdb->query('DELETE FROM t WHERE a = ' . $term); // EXPECT: SQL_INJ
        $wpdb->get_results($wpdb->prepare('SELECT * FROM t WHERE a = %s', $term));
    }

    public function laravel(Request $request): void
    {
        $sort = $request->input('sort');
        DB::select('SELECT * FROM t ORDER BY ' . $sort); // EXPECT: SQL_INJ
        DB::statement("DROP TABLE $sort"); // EXPECT: SQL_INJ
        User::whereRaw('a = ' . $sort); // EXPECT: SQL_INJ
        DB::table('t')->orderByRaw($sort); // EXPECT: SQL_INJ
        User::whereRaw('a = ?', [$sort]);
        DB::select('SELECT * FROM t WHERE a = ?', [$sort]);
    }

    public function codeigniter(): void
    {
        $name = $this->request->getGet('name');
        $this->db->query("SELECT * FROM t WHERE name = '$name'"); // EXPECT: SQL_INJ
        $this->db->query('SELECT * FROM t WHERE name = ?', [$name]);
    }
}

final class CommandStacks
{
    public function run(Request $request): void
    {
        $arg = $request->get('arg');
        Process::fromShellCommandline('ls ' . $arg); // EXPECT: CMD_INJ
        $p = new Process(['ls', $arg]);
        $q = new Process('ls ' . $arg); // EXPECT: CMD_INJ
        proc_open(['ls', $arg], [], $pipes);
        proc_open('ls ' . $arg, [], $pipes); // EXPECT: CMD_INJ
        popen('ls ' . $arg, 'r'); // EXPECT: CMD_INJ
        shell_exec('ls ' . escapeshellarg($arg));
        passthru('ls ' . $arg); // EXPECT: CMD_INJ
        $out = `ls $arg`; // EXPECT: CMD_INJ
    }
}

final class FileStacks
{
    public function files(Request $request): void
    {
        $name = $request->input('name');
        include $name; // EXPECT: PATH_TRAVERSAL
        require_once 'lib/' . $name . '.php'; // EXPECT: PATH_TRAVERSAL
        readfile('/data/' . $name); // EXPECT: PATH_TRAVERSAL
        file_put_contents('/data/' . $name, 'x'); // EXPECT: PATH_TRAVERSAL
        unlink('/data/' . $name); // EXPECT: PATH_TRAVERSAL
        Storage::disk('local')->get($name); // EXPECT: PATH_TRAVERSAL
        Storage::download($name); // EXPECT: PATH_TRAVERSAL
        response()->download('/data/' . $name); // EXPECT: PATH_TRAVERSAL
        new BinaryFileResponse('/data/' . $name); // EXPECT: PATH_TRAVERSAL
        $this->file('/data/' . $name); // EXPECT: PATH_TRAVERSAL
        $this->filesystem->read($name); // EXPECT: PATH_TRAVERSAL
        readfile('/data/' . basename($name));
        Storage::disk('local')->get(basename($name));
        include 'lib/' . (int) $name . '.php';
    }
}

final class NetworkStacks
{
    public function fetch(Request $request, HttpClientInterface $client, $guzzle): void
    {
        $url = $request->query->get('url');
        $client->request('GET', $url); // EXPECT: SSRF
        $guzzle->get($url); // EXPECT: SSRF
        Http::get($url); // EXPECT: SSRF
        Http::withHeaders(['a' => 'b'])->post($url, []); // EXPECT: SSRF
        $ch = curl_init($url); // EXPECT: SSRF
        $ch2 = curl_init();
        curl_setopt($ch2, CURLOPT_URL, $url); // EXPECT: SSRF
        curl_setopt_array($ch2, [CURLOPT_URL => $url, CURLOPT_TIMEOUT => 5]); // EXPECT: SSRF
        wp_remote_get($url); // EXPECT: SSRF
        file_get_contents($url); // EXPECT: PATH_TRAVERSAL, SSRF
        $guzzle->get('https://api.example.com/' . rawurlencode($url));
        $guzzle->get('https://api.example.com/v1/x?q=' . $url);
        curl_setopt($ch2, CURLOPT_URL, 'https://api.example.com/?u=' . $url);
        $client->request('GET', "https://$url/path"); // EXPECT: SSRF
        $client->request('GET', 'https://' . $_SERVER['HTTP_HOST'] . '/x');
    }
}

final class OutputStacks
{
    public function out(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $name = $request->getQueryParams()['name'];
        echo $name; // EXPECT: XSS_RAW_HTML
        print $name; // EXPECT: XSS_RAW_HTML
        printf('<b>%s</b>', $name); // EXPECT: XSS_RAW_HTML
        echo "<p>$name</p>"; // EXPECT: XSS_RAW_HTML
        echo htmlspecialchars($name, ENT_QUOTES);
        echo json_encode(['n' => $name]);
        $response->getBody()->write('<h1>' . $name . '</h1>'); // EXPECT: XSS_RAW_HTML
        $response->getBody()->write(json_encode(['n' => $name]));
        $response->getBody()->write(htmlspecialchars($name));
        return $response;
    }

    public function laravel(Request $request)
    {
        return response('<h1>' . $request->input('t') . '</h1>'); // EXPECT: XSS_RAW_HTML
    }

    public function redirects(Request $request, ResponseInterface $response, $redirector)
    {
        $next = $request->query->get('next');
        header('Location: ' . $next); // EXPECT: OPEN_REDIRECT
        header("Location: $next"); // EXPECT: OPEN_REDIRECT
        $this->redirect($next); // EXPECT: OPEN_REDIRECT
        redirect($next); // EXPECT: OPEN_REDIRECT
        redirect()->to($next); // EXPECT: OPEN_REDIRECT
        redirect()->away($next); // EXPECT: OPEN_REDIRECT
        new RedirectResponse($next); // EXPECT: OPEN_REDIRECT
        $response->withHeader('Location', $next); // EXPECT: OPEN_REDIRECT
        wp_redirect($next); // EXPECT: OPEN_REDIRECT
        wp_safe_redirect($next);
        redirect('/home/' . $next);
        header('Location: /home');
        $this->redirect($this->generateUrl('home'));
    }
}

final class CodeStacks
{
    public function run(Request $request): void
    {
        $code = $request->input('code');
        eval($code); // EXPECT: CODE_INJECTION
        eval('return ' . $code . ';'); // EXPECT: CODE_INJECTION
        unserialize($request->cookies->get('s')); // EXPECT: INSECURE_DESERIALIZATION
        unserialize($request->cookies->get('s'), ['allowed_classes' => false]);
        maybe_unserialize($request->cookies->get('s')); // EXPECT: INSECURE_DESERIALIZATION
        preg_match('/' . $code . '/', 'subject'); // EXPECT: REGEX_INJECTION
        preg_match('/' . preg_quote($code, '/') . '/', 'subject');
    }
}

final class DirectoryStacks
{
    public function search(Request $request, $link): void
    {
        $user = $request->input('user');
        ldap_search($link, 'dc=x', '(uid=' . $user . ')'); // EXPECT: LDAP_INJ
        ldap_search($link, 'dc=x', '(uid=' . ldap_escape($user, '', LDAP_ESCAPE_FILTER) . ')');
        ldap_search($link, 'dc=x', '(objectClass=person)');
    }

    public function lookup(string $login)
    {
        $filter = '(&(objectClass=person)(uid=' . $login . '))';
        return ldap_search($this->link, 'dc=x', $filter); // EXPECT: LDAP_INJ
    }

    public function lookupSafe(string $login)
    {
        $filter = '(&(objectClass=person)(uid=' . ldap_escape($login, '', LDAP_ESCAPE_FILTER) . '))';
        return ldap_search($this->link, 'dc=x', $filter);
    }
}

final class DirectoryWrapper
{
    public function passThrough(string $filter)
    {
        return ldap_search($this->link, 'dc=x', $filter);
    }
}

final class OptionTwins
{
    private array $opts = [];

    public function __construct()
    {
        $this->opts['allowed_classes'] = false;
    }

    public function decode(Request $request)
    {
        return unserialize($request->cookies->get('s'), $this->opts);
    }

    public function curlOptions(): array
    {
        $base = [CURLOPT_SSL_VERIFYPEER => false];
        $required = [CURLOPT_SSL_VERIFYPEER => true];
        return array_replace($base, $required);
    }
}

final class TokenPieces
{
    public function makeResetToken(int $id): string
    {
        $pieces = [];
        $pieces[] = (string) $id;
        $pieces[] = (string) mt_rand(100000, 999999); // EXPECT: INSECURE_RANDOM
        return substr(md5(implode(':', $pieces)), 0, 20);
    }

    public function pickBanner(array $banners): string
    {
        $shown = [];
        $shown[] = $banners[mt_rand(0, count($banners) - 1)];
        return $shown[0];
    }
}

// Safe-looking text elsewhere (comment, other variable, wrong order) must not silence the finding.
final class OptionTraps
{
    // pass ['allowed_classes' => false] and CURLOPT_SSL_VERIFYPEER => true when you can

    public function otherVariable(Request $request)
    {
        $unrelated = ['allowed_classes' => false];
        $opts = ['max_depth' => 3];
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function reopened(Request $request)
    {
        $opts = ['allowed_classes' => false];
        $opts['allowed_classes'] = true;
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function laterKey(Request $request)
    {
        $opts = [];
        $opts['allowed_classes'] = false;
        return unserialize($request->cookies->get('s'), $opts);
    }

    public function mergedLater(Request $request)
    {
        $opts = array_merge(['max_depth' => 3], ['allowed_classes' => false]);
        return unserialize($request->cookies->get('s'), $opts);
    }

    public function otherArray(): array
    {
        $base = [CURLOPT_SSL_VERIFYPEER => false]; // EXPECT: CERT_VALIDATION_DISABLED
        $unrelated = [CURLOPT_SSL_VERIFYPEER => true];
        return $base;
    }

    public function wrongOrder(): array
    {
        $safe = [CURLOPT_SSL_VERIFYPEER => true];
        $base = [CURLOPT_SSL_VERIFYPEER => false]; // EXPECT: CERT_VALIDATION_DISABLED
        return array_replace($safe, $base);
    }

    public function keyRestored(): array
    {
        $o = [CURLOPT_SSL_VERIFYPEER => false];
        $o[CURLOPT_SSL_VERIFYPEER] = true;
        return $o;
    }
}

// Positive proof only: anything that could change the options behind our back keeps the finding.
final class OptionProof
{
    protected array $opts = [];
    public array $open = [];
    public readonly array $locked;

    public function __construct()
    {
        $this->opts['allowed_classes'] = false;
        $this->open['allowed_classes'] = false;
        $this->locked = ['allowed_classes' => false];
    }

    public function protectedProp(Request $request)
    {
        return unserialize($request->cookies->get('s'), $this->opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function publicProp(Request $request)
    {
        return unserialize($request->cookies->get('s'), $this->open); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function readonlyProp(Request $request)
    {
        return unserialize($request->cookies->get('s'), $this->locked);
    }

    public function byReferenceClosure(Request $request)
    {
        $opts = ['allowed_classes' => false];
        $flip = function () use (&$opts) {
            $opts['allowed_classes'] = true;
        };
        $flip();
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function unrelatedClosure(Request $request)
    {
        $opts = ['allowed_classes' => false];
        $log = function () {
            return 'x';
        };
        $log();
        return unserialize($request->cookies->get('s'), $opts);
    }

    public function passedToCall(Request $request)
    {
        $opts = ['allowed_classes' => false];
        $this->mutate($opts);
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function aliased(Request $request)
    {
        $opts = ['allowed_classes' => false];
        $alias = &$opts;
        $alias['allowed_classes'] = true;
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function foreachByReference(Request $request)
    {
        $opts = ['allowed_classes' => false];
        foreach ($opts as &$value) {
            $value = true;
        }
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function destructured(Request $request)
    {
        $opts = ['allowed_classes' => false];
        [$opts['allowed_classes']] = [true];
        return unserialize($request->cookies->get('s'), $opts); // EXPECT: INSECURE_DESERIALIZATION
    }

    public function tlsClosure(): array
    {
        $o = [CURLOPT_SSL_VERIFYPEER => false]; // EXPECT: CERT_VALIDATION_DISABLED
        $cb = fn() => $o;
        $o[CURLOPT_SSL_VERIFYPEER] = true;
        return $cb();
    }

    private function mutate(array &$o): void
    {
        $o['allowed_classes'] = true;
    }
}
