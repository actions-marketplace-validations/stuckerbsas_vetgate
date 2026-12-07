<?php
namespace App\Http;

use App\Clients\Fetcher;

class PreviewController
{
    public function preview()
    {
        $f = new Fetcher();
        return $f->get($_GET['url']);
    }
}
