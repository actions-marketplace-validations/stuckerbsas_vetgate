<?php
class Loader
{
    public static function view($page)
    {
        include __DIR__ . '/../views/' . $page . '.php'; // EXPECT: PATH_TRAVERSAL
    }
}
