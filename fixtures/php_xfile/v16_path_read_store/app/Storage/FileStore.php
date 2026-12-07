<?php
namespace App\Storage;

class FileStore
{
    private $base = '/srv/docs/';

    public function read($name)
    {
        return file_get_contents($this->base . $name); // EXPECT: PATH_TRAVERSAL
    }
}
