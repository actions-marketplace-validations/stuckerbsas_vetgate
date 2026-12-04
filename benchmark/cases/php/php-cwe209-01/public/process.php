<?php
try {
    run_job();
} catch (Exception $e) {
    http_response_code(500);
    echo $e->getTraceAsString();
}
