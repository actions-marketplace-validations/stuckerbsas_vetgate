<?php
// FIXTURE-RULES: XSS_RAW_HTML, PATH_TRAVERSAL

// The client-supplied file name is text the attacker chooses: echoing it is XSS. PHP strips directory parts from
// `name`, so a path built from it alone is low; `type` and `full_path` are client-controlled and stay high.

function echo_name()
{
    echo "File uploaded: " . $_FILES['file']['name']; // EXPECT: XSS_RAW_HTML
}

function echo_name_escaped()
{
    echo "File uploaded: " . htmlspecialchars($_FILES['file']['name']);
}

function move_by_name()
{
    move_uploaded_file($_FILES['file']['tmp_name'], 'images/' . $_FILES['file']['name']); // EXPECT: PATH_TRAVERSAL
}

function move_by_full_path()
{
    move_uploaded_file($_FILES['file']['tmp_name'], 'images/' . $_FILES['file']['full_path']); // EXPECT: PATH_TRAVERSAL
}

function move_random_name()
{
    $ext = pathinfo($_FILES['file']['name'], PATHINFO_EXTENSION);
    if (!in_array(strtolower($ext), ['jpg', 'png'], true)) {
        return;
    }
    $target = bin2hex(random_bytes(16)) . '.' . $ext;
    move_uploaded_file($_FILES['file']['tmp_name'], 'images/' . $target);
}

function server_side_keys()
{
    $img = imagecreatefromjpeg($_FILES['file']['tmp_name']);
    $f = $_FILES['file'];
    $copy = file_get_contents($f['tmp_name']);
    echo $_FILES['file']['size'];
}

function alias_name()
{
    $f = $_FILES['file'];
    return file_get_contents('/srv/' . $f['name']); // EXPECT: PATH_TRAVERSAL
}
