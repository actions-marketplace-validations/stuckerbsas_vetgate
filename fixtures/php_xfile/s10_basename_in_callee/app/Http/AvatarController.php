<?php
namespace App\Http;

use App\Storage\Avatars;

class AvatarController
{
    public function show()
    {
        return Avatars::read($_GET['file']);
    }
}
