<?php
function my_plugin_lookup() {
    $id = $_GET['id'];
    wp_send_json(my_plugin_find_user($id));
}
