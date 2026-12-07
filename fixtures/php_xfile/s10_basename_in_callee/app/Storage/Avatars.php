<?php
namespace App\Storage;

class Avatars
{
    public static function read($file)
    {
        return file_get_contents('/srv/avatars/' . basename($file));
    }
}
