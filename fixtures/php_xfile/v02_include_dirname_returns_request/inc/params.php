<?php
function param($key) {
    return isset($_GET[$key]) ? $_GET[$key] : '';
}
