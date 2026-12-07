<?php
require_once plugin_dir_path(__FILE__) . 'includes/class-lookup.php';
add_action('wp_ajax_lookup', function () {
    $lookup = new Lookup();
    wp_send_json($lookup->by_term($_POST['term']));
});
