<?php

class Layout
{
    public function render(): void
    {
        $user = $_GET['user'] ?? 'guest';
        foreach (['header', 'nav', 'footer'] as $part) {
            include __DIR__ . '/partials/' . $part . '.php';
        }
        echo htmlspecialchars($user);
    }
}
