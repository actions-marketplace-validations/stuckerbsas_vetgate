<h1>Edit</h1>
<form method="POST" action="/profile">
    @csrf
    <input type="text" name="name">
    <button type="submit">Save</button>
</form>
