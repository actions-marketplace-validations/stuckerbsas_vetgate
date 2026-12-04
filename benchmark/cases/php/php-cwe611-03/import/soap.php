<?php
function load_document(string $payload): DOMDocument
{
    $flags = LIBXML_NOENT | LIBXML_DTDLOAD | LIBXML_NOCDATA;
    $dom = new DOMDocument('1.0', 'UTF-8');
    $dom->loadXML($payload, $flags);
    return $dom;
}
