<?php
// FIXTURE-RULES: EXCEPTION_DETAILS_IN_RESPONSE, LOG_SENSITIVE_DATA, MASS_ASSIGNMENT_ROLE, JWT_VALIDATION_DISABLED

// Exception details reaching the response, secrets reaching logs, whole request arrays reaching unguarded models,
// and bearer tokens decoded without a signature check.

final class ErrorView
{
    public function __construct(
        public readonly string $message,
        public readonly string $where,
        public readonly string $trace,
    ) {
    }

    public static function from(Throwable $e): self
    {
        return new self($e->getMessage(), $e->getFile() . ':' . $e->getLine(), $e->getTraceAsString());
    }
}

final class ErrorHandler
{
    public function handle(ServerRequestInterface $request, Throwable $e, ResponseInterface $response)
    {
        $view = ErrorView::from($e);
        $payload = ['error' => $view->message, 'where' => $view->where, 'trace' => explode("\n", $view->trace)];
        $response->getBody()->write(json_encode($payload)); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        return $response;
    }

    public function generic(ServerRequestInterface $request, Throwable $e, ResponseInterface $response)
    {
        $this->logger->error('failed', ['exception' => $e]);
        $response->getBody()->write(json_encode(['error' => 'Something went wrong']));
        return $response;
    }

    public function debugOnly(Throwable $e, bool $debug)
    {
        if ($debug) {
            return response()->json(['trace' => $e->getTraceAsString()]);
        }
        return response()->json(['error' => 'Server error'], 500);
    }

    public function fromCatch()
    {
        try {
            $this->work();
        } catch (PDOException $e) {
            return response()->json(['driver' => $e->errorInfo]); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        }
    }

    public function logged()
    {
        try {
            $this->work();
        } catch (Exception $e) {
            $this->logger->error($e->getTraceAsString());
            return response()->json(['error' => 'failed']);
        }
    }
}

final class LoginAudit
{
    private array $queue = [];

    public function attempt(Request $request): void
    {
        $record = [
            'email' => $request->input('email'),
            'password' => $request->input('password'),
            'ip' => $request->ip(),
        ];
        $this->queue[] = $record;
        $this->flush();
    }

    private function flush(): void
    {
        foreach ($this->queue as $entry) {
            Log::info('login attempt', $entry); // EXPECT: LOG_SENSITIVE_DATA
        }
        $this->queue = [];
    }

    public function attemptMasked(Request $request): void
    {
        $record = ['email' => $request->input('email'), 'password' => $request->input('password')];
        $record['password'] = '[redacted]';
        Log::info('login attempt', $record);
    }

    public function attemptStripped(Request $request): void
    {
        $record = $request->except(['password', '_token']);
        Log::info('login attempt', $record);
    }

    public function attemptWhitelisted(Request $request): void
    {
        Log::info('login attempt', $request->only(['email', 'ip']));
    }

    public function wholeBody(Request $request): void
    {
        $context = ['body' => $request->all()];
        Log::debug('incoming', $context); // EXPECT: LOG_SENSITIVE_DATA
    }

    public function viaMessage(Request $request): void
    {
        $token = $request->header('Authorization');
        $line = sprintf('call with %s', $token);
        $this->logger->info($line); // EXPECT: LOG_SENSITIVE_DATA
    }

    public function hashed(Request $request): void
    {
        $token = $request->header('Authorization');
        $this->logger->info('call', ['fingerprint' => hash('sha256', $token)]);
    }
}

class Member extends Model
{
    protected $guarded = [];
}

class Note extends Model
{
    protected $fillable = ['title', 'body'];
}

final class MemberController extends Controller
{
    private array $attributes = [];

    private function collect(Request $request): void
    {
        $this->attributes = $request->except(['_token']);
    }

    public function update(Request $request, Member $member)
    {
        $this->collect($request);
        $member->fill($this->attributes); // EXPECT: MASS_ASSIGNMENT_ROLE
        $member->save();
    }

    public function updateValidated(Request $request, Member $member)
    {
        $member->fill($request->validated());
        $member->save();
    }

    public function updateOnly(Request $request, Member $member)
    {
        $member->fill($request->only(['name', 'bio']));
        $member->save();
    }

    public function updateFields(Request $request, Member $member)
    {
        $member->fill(['name' => $request->input('name')]);
        $member->save();
    }

    public function noteUpdate(Request $request, Note $note)
    {
        $note->fill($request->all());
        $note->save();
    }

    public function create(Request $request)
    {
        return Member::create($request->all()); // EXPECT: MASS_ASSIGNMENT_ROLE
    }
}

final class ManualBearer
{
    public function claims(string $token): array
    {
        $segments = explode('.', $token);
        return json_decode(base64_decode($segments[1]), true); // EXPECT: JWT_VALIDATION_DISABLED
    }
}

final class VerifiedBearer
{
    public function claims(string $token, string $secret): ?array
    {
        $segments = explode('.', $token);
        $expected = hash_hmac('sha256', $segments[0] . '.' . $segments[1], $secret, true);
        if (!hash_equals($expected, base64_decode($segments[2]))) {
            return null;
        }
        return json_decode(base64_decode($segments[1]), true);
    }
}
