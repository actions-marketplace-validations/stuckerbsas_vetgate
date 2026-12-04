<?php
add_action('template_redirect', function () {
    if (isset($_REQUEST['jump'])) {
        wp_safe_redirect($_REQUEST['jump']);
        exit;
    }
});
