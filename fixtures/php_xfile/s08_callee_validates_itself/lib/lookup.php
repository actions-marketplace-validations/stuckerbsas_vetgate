<?php
function lookup_order($id) {
    if (!ctype_digit($id)) {
        return 'invalid';
    }
    $conn = mysqli_connect('localhost', 'u', 'p', 'shop');
    return mysqli_query($conn, "SELECT * FROM orders WHERE id = $id");
}
