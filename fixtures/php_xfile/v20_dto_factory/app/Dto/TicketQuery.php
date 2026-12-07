<?php
namespace App\Dto;

use Illuminate\Http\Request;

class TicketQuery
{
    public $status;

    public static function fromRequest(Request $request): self
    {
        $q = new self();
        $q->status = $request->input('status');
        return $q;
    }
}
