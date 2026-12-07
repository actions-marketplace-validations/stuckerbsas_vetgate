<?php
namespace App\Concerns;

trait WritesFiles
{
    protected function readExport($name)
    {
        return file_get_contents('/var/exports/' . $name); // EXPECT: PATH_TRAVERSAL
    }
}
