<?php
// FIXTURE-RULES: ENDPOINT_NO_AUTH, CORS_PERMISSIVE, NOSQL_INJ
// Every route here is protected by middleware: no ENDPOINT_NO_AUTH.
// No credentials header and no MongoDB: no CORS_PERMISSIVE, no NOSQL_INJ.

Route::middleware('auth:sanctum')->group(function () {
    Route::post('/items', [ItemController::class, 'store']); // SAFE: auth middleware
});

header('Access-Control-Allow-Origin: *'); // SAFE: no credentials
$rows = $collection->find($_GET); // SAFE: not a MongoDB file (Laravel collection)
