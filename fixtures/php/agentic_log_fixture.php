<?php
// FIXTURE-RULES: BROAD_CATCH_SILENT_RETURN
// A log line before the return does not change what the catch-all hands back.

class AccessGate
{
    // ---- bad: logs, then fails open
    public function authorizeAccess($user, string $resource): bool
    {
        try {
            return $this->acl->check($user->id, $resource);
        } catch (\Throwable $e) { // EXPECT: BROAD_CATCH_SILENT_RETURN
            $this->logger->warning('acl lookup failed', ['resource' => $resource]);

            return true;
        }
    }

    // ---- good: logs, then fails closed
    public function authorizeView($user, string $resource): bool
    {
        try {
            return $this->acl->check($user->id, $resource);
        } catch (\Throwable $e) {
            $this->logger->warning('acl lookup failed', ['resource' => $resource]);

            return false;
        }
    }
}
