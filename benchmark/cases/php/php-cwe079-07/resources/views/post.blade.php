<article>
    <h1>{{ $post->title }}</h1>
    <div class="body">{!! $post->rendered_body !!}</div>
    <p>Asked by {{ request('author') }}</p>
</article>
