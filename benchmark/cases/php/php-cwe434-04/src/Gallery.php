<?php

class Gallery
{
    public function add(): string
    {
        $original = $_FILES['photo']['name'];
        $target = '/var/www/html/static/img/' . $original;
        file_put_contents($target, file_get_contents($_FILES['photo']['tmp_name']));
        return $target;
    }
}
