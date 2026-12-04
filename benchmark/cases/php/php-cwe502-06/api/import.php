<?php
$data = json_decode(file_get_contents('php://input'), true);
if (!is_array($data)) {
    http_response_code(400);
    exit;
}
echo json_encode(['received' => count($data)]);
