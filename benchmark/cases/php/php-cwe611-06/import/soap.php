<?php
function load_document(string $payload): DOMDocument
{
    $dom = new DOMDocument('1.0', 'UTF-8');
    $dom->loadXML($payload, LIBXML_NONET | LIBXML_NOCDATA);
    return $dom;
}
