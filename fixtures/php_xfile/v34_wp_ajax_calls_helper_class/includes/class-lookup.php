<?php
class Lookup
{
    public function by_term($term)
    {
        global $wpdb;
        return $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title LIKE '%$term%'"); // EXPECT: SQL_INJ
    }
}
