<?php
/* Plugin Name: My Plugin */
require_once plugin_dir_path(__FILE__) . 'includes/handlers.php';
require_once plugin_dir_path(__FILE__) . 'includes/queries.php';
add_action('wp_ajax_my_lookup', 'my_plugin_lookup');
