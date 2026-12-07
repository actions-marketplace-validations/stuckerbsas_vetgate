<?php
// FIXTURE-RULES: LOG_SENSITIVE_DATA

// A processor that only adds context is not a redaction: the request body still reaches the log.
final class ContextLogging
{
    public function boot(Logger $logger): void
    {
        $logger->pushProcessor(fn ($record) => $this->withRequestId($record));
    }

    public function record(Request $request): void
    {
        $this->logger->info('signup', $request->all()); // EXPECT: LOG_SENSITIVE_DATA
    }
}
