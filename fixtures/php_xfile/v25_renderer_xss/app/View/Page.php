<?php
namespace App\View;

class Page
{
    public function greeting($name)
    {
        print "<p>Hello, " . $name . "</p>"; // EXPECT: XSS_RAW_HTML
    }
}
