<?php
function read_feed(string $xml)
{
    return simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
}

$f = read_feed(file_get_contents('feed.xml'));
echo (string) $f->channel->title;
