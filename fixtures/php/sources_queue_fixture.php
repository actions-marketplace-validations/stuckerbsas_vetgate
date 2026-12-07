<?php
// FIXTURE-RULES: CMD_INJ, SQL_INJ, PATH_TRAVERSAL, XSS_RAW_HTML, SSRF

// Non-HTTP untrusted sources: queue messages, plus same-file helpers judged by their body and not their name.

final class ResizeMessage
{
    public function __construct(
        public readonly string $source,
        public readonly int $width,
        public readonly string $label,
    ) {
    }
}

#[AsMessageHandler]
final class ResizeHandler
{
    public function __invoke(ResizeMessage $message): void
    {
        $cmd = 'convert ' . $message->source . ' -resize ' . $message->width;
        shell_exec($cmd); // EXPECT: CMD_INJ
    }

    public function numericOnly(ResizeMessage $message): void
    {
        shell_exec('convert in.png -resize ' . $message->width);
    }

    public function quoted(ResizeMessage $message): void
    {
        shell_exec('convert ' . escapeshellarg($message->source) . ' out.png');
    }
}

final class AmqpWorker
{
    public function callback(AMQPMessage $msg): void
    {
        $body = json_decode($msg->getBody(), true);
        DB::select('SELECT * FROM jobs WHERE id = ' . $body['id']); // EXPECT: SQL_INJ
    }

    public function callbackSafe(AMQPMessage $msg): void
    {
        $body = json_decode($msg->getBody(), true);
        DB::select('SELECT * FROM jobs WHERE id = ' . (int) $body['id']);
        DB::select('SELECT * FROM jobs WHERE id = ?', [$body['id']]);
    }
}

final class NotAHandler
{
    public function run(ResizeMessage $message): void
    {
        shell_exec('convert ' . $message->source);
    }
}

// A same-file helper named like a sanitizer is judged by what it does.
final class NamedHelpers
{
    private function cleanName(string $raw): string
    {
        return implode('', array_map('trim', explode('|', rawurldecode($raw))));
    }

    private function cleanBase(string $raw): string
    {
        return basename($raw);
    }

    public function weak(Request $request): void
    {
        readfile('/data/' . $this->cleanName($request->input('f'))); // EXPECT: PATH_TRAVERSAL
    }

    public function strong(Request $request): void
    {
        readfile('/data/' . $this->cleanBase($request->input('f')));
    }
}

// A host check through derived values (parse_url, strtolower, ??) validates the original URL.
final class HostChecks
{
    private const ALLOWED = ['img.example.com'];

    private function permitted(string $raw): ?string
    {
        $parts = parse_url($raw);
        $host = strtolower($parts['host'] ?? '');
        if (!in_array($host, self::ALLOWED, true)) {
            return null;
        }
        return $raw;
    }

    public function fetch(Request $request, $client): void
    {
        $url = $this->permitted((string) $request->query->get('src'));
        if ($url !== null) {
            $client->request('GET', $url);
        }
    }

    public function fetchRaw(Request $request, $client): void
    {
        $url = (string) $request->query->get('src');
        $client->request('GET', $url); // EXPECT: SSRF
    }
}

// WordPress shortcode callbacks return HTML.
final class Greeting
{
    public function boot(): void
    {
        add_shortcode('greet', [$this, 'render']);
    }

    public function render($attrs): string
    {
        $name = trim((string) wp_unslash($_GET['who']));
        return '<p>Hello ' . $name . '</p>'; // EXPECT: XSS_RAW_HTML
    }
}

final class GreetingSafe
{
    public function boot(): void
    {
        add_shortcode('greet_safe', [$this, 'render']);
    }

    public function render($attrs): string
    {
        $name = trim((string) wp_unslash($_GET['who']));
        return '<p>Hello ' . esc_html($name) . '</p>';
    }
}
