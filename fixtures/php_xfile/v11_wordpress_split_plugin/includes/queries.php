<?php
function my_plugin_find_user($id) {
    global $wpdb;
    return $wpdb->get_results("SELECT * FROM {$wpdb->prefix}users WHERE ID = " . $id); // EXPECT: SQL_INJ
}
