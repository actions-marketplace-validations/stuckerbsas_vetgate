<?php
namespace App\Http\Controllers;

use App\Dto\TicketQuery;
use App\Repositories\TicketRepository;
use Illuminate\Http\Request;

class TicketController
{
    public function index(Request $request, TicketRepository $repo)
    {
        $query = TicketQuery::fromRequest($request);
        return $repo->search($query);
    }
}
