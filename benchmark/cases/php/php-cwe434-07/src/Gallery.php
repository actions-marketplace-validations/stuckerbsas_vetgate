<?php

class Gallery
{
    public function add(): string
    {
        $info = getimagesize($_FILES['photo']['tmp_name']);
        if ($info === false) {
            throw new RuntimeException('not an image');
        }
        $label = $_FILES['photo']['name'];
        $target = '/var/www/html/static/img/' . uniqid('img_', true) . '.png';
        move_uploaded_file($_FILES['photo']['tmp_name'], $target);
        return htmlspecialchars($label);
    }
}
