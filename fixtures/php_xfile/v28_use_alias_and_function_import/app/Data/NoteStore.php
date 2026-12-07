<?php
namespace App\Data;

class NoteStore
{
    public function tagged($tag)
    {
        global $wpdb;
        return $wpdb->get_results("SELECT * FROM notes WHERE tag = '$tag'"); // EXPECT: SQL_INJ
    }
}
