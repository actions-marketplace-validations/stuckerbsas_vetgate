<?php
// FIXTURE-RULES: JWT_VALIDATION_DISABLED

// A hand-decoded token payload is a finding at high only when the token comes from the request in this file and
// its claims decide who the caller is. A helper that reads an identifier from a token of unknown origin is low.

final class RequestAuth
{
    public function userFromBearer($request, $users)
    {
        $token = $request->bearerToken();
        $parts = explode('.', $token);
        $claims = json_decode(base64_decode(strtr($parts[1], '-_', '+/')), true); // EXPECT: JWT_VALIDATION_DISABLED
        return $users->find($claims['sub']);
    }

    public function roleFromHeader()
    {
        $parts = explode('.', $_SERVER['HTTP_AUTHORIZATION']);
        $payload = json_decode(base64_decode($parts[1]), true); // EXPECT: JWT_VALIDATION_DISABLED
        return $payload['role'] === 'admin';
    }
}

final class IssuedTokenId
{
    // the application's own freshly issued token: only the jti is read, nothing is trusted for authentication
    public static function of(string $accessToken): ?string
    {
        $parts = explode('.', $accessToken);
        $payload = json_decode((string) base64_decode(strtr($parts[1], '-_', '+/'), true), true); // EXPECT: JWT_VALIDATION_DISABLED
        return is_array($payload) && is_string($payload['jti'] ?? null) ? $payload['jti'] : null;
    }
}

final class VerifiedFirst
{
    public function user($request, string $secret, $users)
    {
        $parts = explode('.', $request->bearerToken());
        $header = json_decode(base64_decode($parts[0]), true);
        $kid = $header['kid'] ?? null;
        $sig = hash_hmac('sha256', $parts[0] . '.' . $parts[1], $secret, true);
        if (!hash_equals($sig, base64_decode($parts[2]))) {
            return null;
        }
        return $users->find(json_decode(base64_decode($parts[1]), true)['sub']);
    }
}

final class SplitHelper
{
    public function authenticate($request)
    {
        $claims = $this->claimsOf(substr($request->getHeaderLine('Authorization'), 7));
        if ($claims === null || ($claims['exp'] ?? 0) < time()) {
            return null;
        }
        return new AuthenticatedUser((string) $claims['sub']);
    }

    private function claimsOf(string $token): ?array
    {
        $segments = explode('.', $token);
        return json_decode(base64_decode($segments[1]), true); // EXPECT: JWT_VALIDATION_DISABLED
    }
}
