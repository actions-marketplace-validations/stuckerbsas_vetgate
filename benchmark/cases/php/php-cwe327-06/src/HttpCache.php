<?php

class HttpCache
{
    public function key(string $url): string
    {
        return 'page_' . md5($url);
    }

    public function etag(string $body): string
    {
        return '"' . sha1($body) . '"';
    }
}
