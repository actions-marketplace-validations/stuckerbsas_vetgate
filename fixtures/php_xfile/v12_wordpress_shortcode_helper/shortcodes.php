<?php
require_once __DIR__ . '/html.php';
add_shortcode('banner', 'banner_shortcode');
function banner_shortcode($atts) {
    return banner_markup($_GET['msg']);
}
