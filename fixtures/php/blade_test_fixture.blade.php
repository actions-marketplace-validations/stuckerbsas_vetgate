{{-- FIXTURE-RULES: XSS_RAW_HTML --}}
<p>{!! request('bio') !!}</p> {{-- EXPECT: XSS_RAW_HTML --}}
<p>{{ request('bio') }}</p> {{-- SAFE: escaped --}}
<div>{!! $post->rendered_html !!}</div> {{-- SAFE: not request data --}}
