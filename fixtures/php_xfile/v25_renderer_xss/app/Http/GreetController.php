<?php
namespace App\Http;

use App\View\Page;

class GreetController
{
    public function hello()
    {
        $p = new Page();
        $p->greeting($_GET['name']);
    }
}
