<?php
namespace App\Http\Base;

abstract class BasePage
{
    protected function render($title)
    {
        echo '<h1>' . $title . '</h1>'; // EXPECT: XSS_RAW_HTML
    }
}
