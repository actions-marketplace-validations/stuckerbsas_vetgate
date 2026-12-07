<?php
namespace App\Http;

use App\Http\Base\BasePage;

class AboutPage extends BasePage
{
    public function show()
    {
        $this->render($_GET['title']);
    }
}
