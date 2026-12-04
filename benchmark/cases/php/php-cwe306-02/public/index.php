<?php
use Slim\Factory\AppFactory;

require __DIR__ . '/../vendor/autoload.php';

$app = AppFactory::create();
$app->get('/items', function ($req, $res) {
    $res->getBody()->write(json_encode(Item::all()));
    return $res;
});
$app->post('/items', function ($req, $res) {
    Item::create((array) $req->getParsedBody());
    return $res->withStatus(201);
});
$app->run();
