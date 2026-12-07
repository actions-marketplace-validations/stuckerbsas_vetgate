<?php
namespace App\Repositories;

use App\Dto\TicketQuery;
use Illuminate\Support\Facades\DB;

class TicketRepository
{
    public function search(TicketQuery $query)
    {
        return DB::select("SELECT * FROM tickets WHERE status = '" . $query->status . "'"); // EXPECT: SQL_INJ
    }
}
