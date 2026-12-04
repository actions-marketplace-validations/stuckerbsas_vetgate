<?php

class XmlReader
{
    public function parse(string $xml): array
    {
        $prev = libxml_disable_entity_loader(true);
        $doc = new DOMDocument();
        $doc->loadXML($xml);
        libxml_disable_entity_loader($prev);
        return [$doc->documentElement->nodeName];
    }
}
