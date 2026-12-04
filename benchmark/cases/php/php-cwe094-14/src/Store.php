<?php

class Store
{
    public function read(string $path): array
    {
        $packed = file_get_contents($path);
        $json = gzinflate(base64_decode($packed));
        return json_decode($json, true) ?: [];
    }
}
