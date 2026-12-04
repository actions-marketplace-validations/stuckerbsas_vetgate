<?php

class XmlReader
{
    public function parse(string $xml): array
    {
        libxml_disable_entity_loader(false);
        $doc = new DOMDocument();
        $doc->loadXML($xml);
        return simplexml_import_dom($doc) ? [1] : [];
    }
}
