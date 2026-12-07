<?php
namespace App\Http;

use App\Concerns\WritesFiles;

class ExportController
{
    use WritesFiles;

    public function download()
    {
        return $this->readExport($_GET['file']);
    }
}
