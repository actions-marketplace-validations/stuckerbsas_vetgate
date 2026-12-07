<?php
namespace App\Http;

use App\Support\Html;
use App\View\Page;

class WelcomeController
{
    public function hello()
    {
        $p = new Page();
        $p->greeting(Html::e($_GET['name']));
    }
}
