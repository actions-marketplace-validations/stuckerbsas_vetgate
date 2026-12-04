<?php

namespace App\Services;

use DOMDocument;

class SitemapImporter
{
    public function import(string $path): array
    {
        $dom = new DOMDocument();
        $dom->load($path, LIBXML_NOENT);
        $urls = [];
        foreach ($dom->getElementsByTagName('loc') as $loc) {
            $urls[] = $loc->nodeValue;
        }
        return $urls;
    }
}
