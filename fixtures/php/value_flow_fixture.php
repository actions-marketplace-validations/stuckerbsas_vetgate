<?php
// FIXTURE-RULES: XXE, WEAK_CRYPTO, CERT_VALIDATION_DISABLED, HARDCODED_SECRET, INSECURE_COOKIE

// Literals, flags and secrets reaching sensitive calls through properties, constants, arrays and DTOs.

final class XmlFlags
{
    private const BASE = LIBXML_NONET | LIBXML_NOBLANKS;
    private const RISKY = LIBXML_NOENT | LIBXML_DTDLOAD;
    private int $flags = self::BASE;

    public function widen(bool $resolve): void
    {
        if ($resolve) {
            $this->flags |= self::RISKY;
        }
    }

    public function load(string $xml): ?DOMDocument
    {
        $doc = new DOMDocument();
        return $doc->loadXML($xml, $this->flags) ? $doc : null; // EXPECT: XXE
    }
}

final class XmlFlagsNarrowed
{
    private int $flags = LIBXML_NOENT | LIBXML_NONET;

    public function __construct()
    {
        $this->flags &= ~LIBXML_NOENT;
    }

    public function load(string $xml): ?DOMDocument
    {
        $doc = new DOMDocument();
        return $doc->loadXML($xml, $this->flags) ? $doc : null;
    }

    public function plain(string $xml)
    {
        return simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOBLANKS);
    }
}

final class XmlLocals
{
    public function viaLocal(string $xml)
    {
        $opts = LIBXML_NONET;
        $opts |= LIBXML_NOENT;
        return simplexml_load_string($xml, 'SimpleXMLElement', $opts); // EXPECT: XXE
    }

    public function overwritten(string $xml)
    {
        $opts = LIBXML_NOENT;
        $opts = LIBXML_NONET;
        return simplexml_load_string($xml, 'SimpleXMLElement', $opts);
    }
}

final class Hasher
{
    private array $settings;

    public function __construct(array $overrides = [])
    {
        $this->settings = array_merge(['algo' => 'md5', 'pepper' => 'x'], $overrides);
    }

    public function digest(string $salt, string $password): string
    {
        return hash($this->settings['algo'], $salt . $password); // EXPECT: WEAK_CRYPTO
    }
}

final class HasherStrong
{
    private array $settings;

    public function __construct()
    {
        $defaults = ['algo' => 'md5'];
        $this->settings = array_replace($defaults, ['algo' => 'sha256']);
    }

    public function digest(string $salt, string $password): string
    {
        return hash($this->settings['algo'], $salt . $password);
    }

    public function etag(string $body): string
    {
        return hash('md5', $body);
    }
}

final class Tls
{
    public function weakened($client, string $url): void
    {
        $opts = ['timeout' => 5, 'verify' => true];
        $opts['verify'] = false;
        $client->request('GET', $url, $opts); // EXPECT: CERT_VALIDATION_DISABLED
    }

    public function restored($client, string $url): void
    {
        $opts = ['timeout' => 5, 'verify' => false];
        $opts = array_replace($opts, ['verify' => true]);
        $client->request('GET', $url, $opts);
    }

    public function viaFlag($ch): void
    {
        $verify = false;
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $verify); // EXPECT: CERT_VALIDATION_DISABLED
    }
}

final class Credentials
{
    public function __construct(public readonly string $user, public readonly string $secret)
    {
    }
}

final class Database
{
    private Credentials $creds;

    public function __construct()
    {
        $this->creds = new Credentials('app', 'hunter2-prod');
    }

    public function open(string $dsn): PDO
    {
        return new PDO($dsn, $this->creds->user, $this->creds->secret); // EXPECT: HARDCODED_SECRET
    }
}

final class DatabaseFromEnv
{
    private Credentials $creds;

    public function __construct()
    {
        $this->creds = new Credentials('app', getenv('DB_PASSWORD'));
    }

    public function open(string $dsn): PDO
    {
        return new PDO($dsn, $this->creds->user, $this->creds->secret);
    }

    public function empty(string $dsn): PDO
    {
        return new PDO($dsn, 'root', '');
    }
}

final class Signer
{
    private const KEY = 'a-long-literal-signing-key';

    public function sign(string $data): string
    {
        return hash_hmac('sha256', $data, self::KEY); // EXPECT: HARDCODED_SECRET
    }

    public function signSafe(string $data, string $key): string
    {
        return hash_hmac('sha256', $data, $key);
    }
}

final class LiteralAlgorithm
{
    public function store(string $password): string
    {
        return hash('md5', $password); // EXPECT: WEAK_CRYPTO
    }

    public function cacheKey(string $url): string
    {
        return hash('md5', $url);
    }
}

final class Namespaces
{
    public function apiHash(string $data): string
    {
        return hash_hmac('sha256', $data, 'wc-api');
    }
}

final class Cookies
{
    public function weak(string $value): void
    {
        $opts = ['expires' => time() + 3600, 'path' => '/', 'secure' => true, 'httponly' => true];
        $opts['secure'] = false;
        setcookie('session_id', $value, $opts); // EXPECT: INSECURE_COOKIE
    }

    public function strong(string $value): void
    {
        $opts = ['expires' => time() + 3600, 'path' => '/', 'secure' => false, 'httponly' => true];
        $opts = array_replace($opts, ['secure' => true]);
        setcookie('session_id', $value, $opts);
    }

    public function notAuth(string $value): void
    {
        $opts = ['httponly' => false, 'secure' => true, 'path' => '/'];
        setcookie('theme', $value, $opts);
    }
}
