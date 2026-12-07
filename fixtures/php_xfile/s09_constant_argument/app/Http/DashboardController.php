<?php
namespace App\Http;

use App\Data\StatsRepo;

class DashboardController
{
    public function index(StatsRepo $repo)
    {
        return $repo->forRegion('emea');
    }
}
