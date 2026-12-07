<?php
// FIXTURE-RULES: INSECURE_DESERIALIZATION, SQL_INJ, CMD_INJ

// A queued job's constructor arguments are data from whoever dispatched it. Reported at low only: the file does
// not show the dispatcher.

use Illuminate\Contracts\Queue\ShouldQueue;

final class ImportJob implements ShouldQueue
{
    public function __construct(private string $payload, private int $userId, private array $opts = [])
    {
    }

    public function handle(): void
    {
        $data = unserialize($this->payload); // EXPECT: INSECURE_DESERIALIZATION
    }
}

final class ReportJob implements ShouldQueue
{
    public function __construct(private int $userId, private bool $force)
    {
    }

    public function handle($db): void
    {
        $db->query('SELECT * FROM reports WHERE user_id = ' . $this->userId);
    }
}

final class CleanupJob implements ShouldQueue
{
    public function __construct(private string $dir)
    {
    }

    public function handle(): void
    {
        $dir = basename($this->dir);
        system('rm -rf /var/tmp/' . escapeshellarg($dir));
    }
}

final class ShellJob implements ShouldQueue
{
    public function __construct(private string $dir)
    {
    }

    public function handle(): void
    {
        system('rm -rf /var/tmp/' . $this->dir); // EXPECT: CMD_INJ
    }
}

// Not a job: a plain value object keeps its constructor argument clean.
final class Holder
{
    public function __construct(private string $payload)
    {
    }

    public function read(): mixed
    {
        return unserialize($this->payload);
    }
}
