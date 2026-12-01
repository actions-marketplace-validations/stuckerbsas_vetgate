{{-- FIXTURE-RULES: CSRF_MISSING --}}
<form method="POST" action="/profile"> {{-- EXPECT: CSRF_MISSING --}}
    <input name="name">
</form>
<form method="POST" action="/profile">
    @csrf
    <input name="name">
</form>
<form method="post" action="/x">
    {{ csrf_field() }}
</form>
<form method="GET" action="/search"><input name="q"></form> {{-- SAFE: GET --}}
<form method="POST" action="https://example.com/hook"><input name="q"></form> {{-- SAFE: external action --}}
<form method="POST" wire:submit.prevent="save"><input wire:model="q"></form> {{-- SAFE: Livewire --}}
<form method="POST" action="/z">
    @include('partials.token')
</form>
<form component="ajax-form" method="POST" action="/x"><input name="q"></form> {{-- SAFE: submitted by a JS component --}}
