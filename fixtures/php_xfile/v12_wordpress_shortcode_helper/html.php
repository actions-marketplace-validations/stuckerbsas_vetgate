<?php
function banner_markup($msg) {
    echo '<div class="banner">' . $msg . '</div>'; // EXPECT: XSS_RAW_HTML
}
