<?php
// FIXTURE-RULES: LOG_SENSITIVE_DATA

// Secrets reaching a logger. Removing, masking or hashing the secret before the value reaches the log is safe;
// removing something else, or a helper that does not remove it, is not.

use Illuminate\Support\Arr;

final class LoginAudit
{
    private $logger;

    // ---- still reported

    public function direct($request): void
    {
        $this->logger->info('login', ['password' => $request->input('password')]); // EXPECT: LOG_SENSITIVE_DATA
    }

    public function otherKeyRemoved($request): void
    {
        $data = $request->all();
        unset($data['page']);
        $this->logger->info('login', $data); // EXPECT: LOG_SENSITIVE_DATA
    }

    public function removedFromAnotherCopy($request): void
    {
        $copy = $request->all();
        unset($copy['password']);
        $this->logger->info('login', $request->all()); // EXPECT: LOG_SENSITIVE_DATA
    }

    public function helperThatDoesNotRemove($request): void
    {
        $d = $this->tidy($request->all());
        $this->logger->info('login', $d); // EXPECT: LOG_SENSITIVE_DATA
    }

    private function tidy(array $d): array
    {
        $d['page'] = (int) ($d['page'] ?? 1);
        return $d;
    }

    public function maskNamedButNotMasking($request): void
    {
        $this->logger->info('login', $this->maskAll($request->all())); // EXPECT: LOG_SENSITIVE_DATA
    }

    private function maskAll(array $d): array
    {
        return $d;
    }

    public function unknownHelper($request): void
    {
        $this->logger->info('login', Presenter::filterFields($request->all())); // EXPECT: LOG_SENSITIVE_DATA
    }

    public function resetLink(): void
    {
        $passwordResetUrl = $this->urls->passwordReset($this->user);
        $this->logger->info('mail sent', ['link' => $passwordResetUrl]); // EXPECT: LOG_SENSITIVE_DATA
    }

    // ---- safe

    public function unsetKey($request): void
    {
        $data = $request->all();
        unset($data['password']);
        $this->logger->info('login', $data);
    }

    public function overwriteKey($request): void
    {
        $data = $request->all();
        $data['password'] = '***';
        $this->logger->info('login', $data);
    }

    public function arrExcept($request): void
    {
        $this->logger->info('login', Arr::except($request->all(), ['password', 'token']));
    }

    public function collectExcept($request): void
    {
        $safe = collect($request->all())->except(['password'])->all();
        $this->logger->info('login', $safe);
    }

    public function onlyFields($request): void
    {
        $this->logger->info('login', $request->only(['name', 'email']));
    }

    public function diffKey(array $input): void
    {
        $this->logger->info('login', array_diff_key($input, array_flip(['password', 'token'])));
    }

    public function viaHelper($request): void
    {
        $this->logger->info('login', $this->withoutSecrets($request->all()));
    }

    private function withoutSecrets(array $d): array
    {
        unset($d['password'], $d['token']);
        return $d;
    }

    public function copyThatIsLogged($request): void
    {
        $data = $request->all();
        $copy = $data;
        unset($copy['password']);
        $this->logger->info('login', $copy);
    }

    public function nonSecretFieldsOfAnObject($request): void
    {
        $user = $request->user();
        $this->logger->info('login', ['id' => $user->id, 'email' => $user->email, 'role' => $user->role]);
    }

    public function booleansAndCounts($request): void
    {
        $hasToken = $request->has('token');
        $tokenCount = count($request->input('tokens', []));
        $token = $request->input('token');
        $this->logger->info('login', ['hasToken' => $hasToken, 'tokenCount' => $tokenCount,
            'token_present' => $token !== null, 'token_length' => strlen($token)]);
    }

    public function hashed($request): void
    {
        $this->logger->info('login', ['token' => hash('sha256', $request->input('token'))]);
    }

    public function masked($request): void
    {
        $this->logger->info('login', ['card' => $this->maskCard($request->input('card_number'))]);
    }

    private function maskCard(string $n): string
    {
        return str_repeat('*', max(strlen($n) - 4, 0)) . substr($n, -4);
    }

    public function maskingHelperByName($request): void
    {
        $this->logger->info('login', ['password' => $this->redactor->redact($request->input('password'))]);
    }
}
