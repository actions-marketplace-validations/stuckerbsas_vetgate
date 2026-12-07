<?php
// FIXTURE-RULES: LOG_SENSITIVE_DATA

// A file that installs a masking log processor with a list of sensitive keys is not flagged for logging
// request bodies; a processor without such a list is not evidence.
final class MaskedLogging
{
    private const HIDDEN = ['password', 'token', 'authorization'];

    public function boot(Logger $logger): void
    {
        $logger->pushProcessor(fn ($record) => $this->mask($record));
    }

    public function record(Request $request): void
    {
        $this->logger->info('signup', $request->all());
    }
}
