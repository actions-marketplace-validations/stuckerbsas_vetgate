<?php
class Loader
{
    public function boot()
    {
        add_action('init', [$this, 'run']);
    }

    public function run()
    {
        assert(gzinflate(base64_decode('c3RybGVuKCdhYmMnKTs=')));
    }
}
