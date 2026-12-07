<?php
namespace App\Http;

use App\Data\NoteStore as Notes;
use Illuminate\Http\Request;

class NoteController
{
    public function index(Request $request)
    {
        $notes = new Notes();
        return $notes->tagged($request->input('tag'));
    }
}
