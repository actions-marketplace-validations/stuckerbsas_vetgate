<?php
function run_user_query($id) {
    $conn = mysqli_connect('localhost', 'app', getenv('DB_PASS'), 'shop');
    return mysqli_query($conn, "SELECT * FROM users WHERE id = '" . $id . "'"); // EXPECT: SQL_INJ
}
