<?php
namespace App\Services;

use App\Repositories\OrderRepository;

class OrderService
{
    public function __construct(private OrderRepository $repo) {}

    public function find($ref)
    {
        return $this->repo->byReference($ref);
    }
}
