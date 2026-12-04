<?php
try {
    run_job();
} catch (Exception $e) {
    error_log($e->getTraceAsString());
    http_response_code(500);
    echo 'Internal error';
}
