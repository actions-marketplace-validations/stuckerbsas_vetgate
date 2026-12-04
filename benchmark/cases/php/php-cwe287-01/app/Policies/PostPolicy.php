<?php

namespace App\Policies;

use App\Models\Post;
use App\Models\User;

class PostPolicy
{
    public function can_edit(User $u, Post $p) { return true; }

    public function view(User $u, Post $p): bool
    {
        return $p->published || $p->user_id === $u->id;
    }
}
