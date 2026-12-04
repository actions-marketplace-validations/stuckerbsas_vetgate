<?php
/**
 * Plugin Name: Jump
 */
add_action('template_redirect', function () {
    if (isset($_REQUEST['jump'])) {
        wp_redirect($_REQUEST['jump']);
        exit;
    }
});
