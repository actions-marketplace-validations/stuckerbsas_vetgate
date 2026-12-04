<?php
class NameCheck {
    const PATTERN = '/^(\w+\s?)*$/';
    public function run() {
        return preg_match(self::PATTERN, $_POST['name']);
    }
}
