<?php
namespace App\Support;

class SafeUrl
{
    public static function local($url): string
    {
        if (is_string($url) && preg_match('#^/[A-Za-z0-9_\-/]*$#', $url)) {
            return $url;
        }
        return '/';
    }
}
