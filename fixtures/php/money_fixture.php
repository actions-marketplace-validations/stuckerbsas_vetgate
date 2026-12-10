<?php
// FIXTURE-RULES: MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY, PAID_CALL_UNCAPPED, PAID_CALL_NO_CACHE, BALANCE_LOST_UPDATE, CLIENT_DISCOUNT_UNBOUNDED

declare(strict_types=1);

namespace Fixtures\Money;

use PDO;

final class InvoiceCalculator
{
    // ---- MONEY_FLOAT
    public function seatSubtotal(int $seats, float $seatPriceDollars): float // EXPECT: MONEY_FLOAT
    {
        return $seats * $seatPriceDollars;
    }

    public function seatSubtotalCents(int $seats, int $seatPriceCents): int
    {
        return $seats * $seatPriceCents;
    }

    // ---- CLIENT_DISCOUNT_UNBOUNDED
    public function storageTotal(int $units, int $rateCents, float $discountPct): int
    {
        return (int) round($units * $rateCents * (1 - $discountPct / 100)); // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
    }

    public function storageTotalBounded(int $units, int $rateCents, int $discountPct): int
    {
        $pct = max(0, min(30, $discountPct));
        return intdiv($units * $rateCents * (100 - $pct), 100);
    }
}

final class Charger
{
    public function __construct(private readonly object $http, private readonly string $baseUrl)
    {
    }

    // ---- CHARGE_NO_IDEMPOTENCY
    public function charge(array $payload): array
    {
        $response = $this->http->post($this->baseUrl . '/v1/charges', $payload); // EXPECT: CHARGE_NO_IDEMPOTENCY
        return $response->json();
    }

    public function chargeOnce(array $payload, string $orderId): array
    {
        $response = $this->http
            ->withHeaders(['Idempotency-Key' => 'order-' . $orderId])
            ->post($this->baseUrl . '/v1/charges', $payload);
        return $response->json();
    }
}

final class Notifier
{
    public function __construct(private readonly object $smsGateway, private readonly object $mapsClient)
    {
    }

    // ---- PAID_CALL_UNCAPPED
    public function alertAll(array $events): int
    {
        $sent = 0;
        foreach ($events as $event) {
            $this->smsGateway->sendSms($event['phone'], 'Bay ' . $event['bay']); // EXPECT: PAID_CALL_UNCAPPED
            $sent++;
        }
        return $sent;
    }

    public function alertSome(array $events): int
    {
        $sent = 0;
        foreach (array_slice($events, 0, 50) as $event) {
            $this->smsGateway->sendSms($event['phone'], 'Bay ' . $event['bay']);
            $sent++;
        }
        return $sent;
    }

    // ---- PAID_CALL_NO_CACHE
    public function locate(string $address): array
    {
        return $this->mapsClient->geocodeAddress($address); // EXPECT: PAID_CALL_NO_CACHE
    }
}

final class CreditRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    // ---- BALANCE_LOST_UPDATE
    public function redeem(int $creditId, int $amountCents): void
    {
        $select = $this->pdo->prepare('SELECT balance_cents FROM policy_credits WHERE id = :id'); // EXPECT: BALANCE_LOST_UPDATE
        $select->execute(['id' => $creditId]);
        $balance = (int) $select->fetchColumn();
        $update = $this->pdo->prepare('UPDATE policy_credits SET balance_cents = :balance WHERE id = :id'); // EXPECT: BALANCE_LOST_UPDATE
        $update->execute(['balance' => $balance - $amountCents, 'id' => $creditId]);
    }
}
