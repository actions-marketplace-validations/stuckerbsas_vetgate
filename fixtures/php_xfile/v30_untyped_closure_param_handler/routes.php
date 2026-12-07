<?php
require __DIR__ . '/src/Finder.php';
$finder = new Finder();
$app->get('/find', function ($req, $res) use ($finder) {
    return $res->write($finder->byName($req->getQueryParams()['name']));
});
