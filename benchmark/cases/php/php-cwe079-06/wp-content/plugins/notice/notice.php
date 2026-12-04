<?php
function notice_render(): void
{
    $msg = isset($_GET['msg']) ? $_GET['msg'] : '';
    echo '<div class="notice" title="' . esc_attr($msg) . '">';
    echo '<p>' . esc_html($msg) . '</p>';
    echo '</div>';
}
add_action('admin_notices', 'notice_render');
