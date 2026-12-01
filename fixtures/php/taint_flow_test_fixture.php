<?php
// FIXTURE-RULES: CMD_INJ

class Input {
    public function getInput() { return $_GET['cmd']; }
    public function getFixed() { return 'ls'; }
}

function readParam() { return $_POST['p']; }

// Taint set in one branch survives a clean assignment in the sibling branch.
function branch($flag) {
    if ($flag) { $c = $_GET['cmd']; } else { $c = 'ls'; }
    system($c); // EXPECT: CMD_INJ
}

function switchCase($k) {
    switch ($k) {
        case 1: $c = $_GET['cmd']; break;
        default: $c = 'ls';
    }
    system($c); // EXPECT: CMD_INJ
}

// Straight-line clean assignment still clears taint, and a sink in the clean branch is not tainted.
function straight() {
    $c = $_GET['cmd'];
    $c = 'ls';
    system($c);
}

function cleanBranch($flag) {
    if ($flag) { $c = $_GET['cmd']; } else { $c = 'ls'; system($c); }
}

// Same-file getters.
function viaMethod() {
    $t = new Input();
    $c = $t->getInput();
    system($c); // EXPECT: CMD_INJ
}

function viaFunction() {
    $c = readParam();
    system($c); // EXPECT: CMD_INJ
}

function safeGetter() {
    $t = new Input();
    $c = $t->getFixed();
    system($c);
}
