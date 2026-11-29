<?php
// FIXTURE-RULES: SQL_INJ, PATH_TRAVERSAL
// A superglobal read passed to a validator (is_numeric, ctype_*, in_array, preg_match, filter_var...) is cleared
// only in the same scope, after the validator in source order, and inside the block that holds the validator.

// 1. Validation in function A does not clear the same read in function B.
function validate_only(): bool
{
    return is_numeric($_GET['id']) && ctype_alnum($_GET['file']);
}

function use_unvalidated(mysqli $db)
{
    mysqli_query($db, "SELECT * FROM users WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
    readfile('/var/data/' . $_GET['file']); // EXPECT: PATH_TRAVERSAL
}

// 2. Validation inside a closure does not clear the enclosing function, and vice versa.
function closure_scope(mysqli $db)
{
    $check = function () {
        return is_numeric($_GET['id']);
    };
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
}

function outer_validates(mysqli $db)
{
    if (!ctype_digit($_GET['n'])) {
        exit;
    }
    $run = function () use ($db) {
        mysqli_query($db, "SELECT * FROM t LIMIT " . $_GET['n']); // EXPECT: SQL_INJ
    };
}

// 3. Validation after the use does not clear the earlier use (forward-only).
function validate_too_late(mysqli $db)
{
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
    if (!is_numeric($_GET['id'])) {
        exit;
    }
}

// 4. Validation in an earlier, isolated branch does not clear a sibling branch or code after it.
function isolated_branch(mysqli $db, bool $strict)
{
    if ($strict) {
        if (!ctype_digit($_GET['id'])) {
            exit;
        }
    } else {
        mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
    }
    readfile('/var/data/' . $_GET['id']); // EXPECT: PATH_TRAVERSAL
}

// 5. SAFE: validation before the use in the same function (guard clause).
function guarded(mysqli $db)
{
    if (!is_numeric($_GET['id'])) {
        exit;
    }
    mysqli_query($db, "SELECT * FROM users WHERE id = " . $_GET['id']); // SAFE: validated above
}

// 6. SAFE: use inside the branch the validator guards, and in the same expression after it.
function guarded_branch(mysqli $db)
{
    if (preg_match('/^[a-z0-9_-]+$/', $_GET["file"])) {
        readfile('/var/data/' . $_GET['file']); // SAFE: validated by the if condition (quote style ignored)
    }
    $ok = ctype_digit($_GET['n']) && mysqli_query($db, "SELECT * FROM t LIMIT " . $_GET['n']); // SAFE
}

// 7. Top-level script code is its own scope: function validation does not clear it, top-level validation does.
mysqli_query($conn, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
if (!in_array($_GET['page'], ['home', 'about'], true)) {
    exit;
}
include __DIR__ . '/pages/' . $_GET['page'] . '.php'; // SAFE: allow-listed at top level

// 8. The validator's result must guard the read. A discarded result, a stored result, a negated check without a
//    terminating body, the else branch of a positive check, or `||` after a positive check do not clear taint.
function discarded_result(mysqli $db)
{
    is_numeric($_GET['id']);
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
}

function stored_result(mysqli $db)
{
    $ok = ctype_digit($_GET['id']);
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
}

function else_branch(mysqli $db)
{
    if (ctype_digit($_GET['id'])) {
        echo 'ok';
    } else {
        mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
    }
}

function negated_branch(mysqli $db)
{
    if (!is_numeric($_GET['id'])) {
        mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
    }
}

function negated_no_exit(mysqli $db)
{
    if (!is_numeric($_GET['id'])) {
        error_log('bad id');
    }
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
}

function or_after_positive(mysqli $db)
{
    $r = is_numeric($_GET['id']) || mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
}

// 9. SAFE: `or die` / `|| exit` / `or throw`, guard clauses with throw / return / continue, `!a || !b`,
//    `if (valid) {} else { exit; }` and a ternary.
function or_die(mysqli $db)
{
    is_numeric($_GET['id']) or die('bad id');
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // SAFE: or die
    ctype_digit($_GET['n']) || exit;
    mysqli_query($db, "SELECT * FROM t LIMIT " . $_GET['n']); // SAFE: || exit
    preg_match('/^[a-z]+$/', $_GET['f']) or throw new InvalidArgumentException('bad file');
    readfile('/var/data/' . $_GET['f']); // SAFE: or throw
}

function guard_throw(mysqli $db)
{
    if (!preg_match('/^[a-z]+$/', $_GET['f']) || !ctype_digit($_GET['id'])) {
        throw new InvalidArgumentException('bad input');
    }
    readfile('/var/data/' . $_GET['f']); // SAFE: guard clause (throw)
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // SAFE: second operand of !a || !b
}

function guard_else_exit(mysqli $db)
{
    if (is_numeric($_GET['id'])) {
        echo 'ok';
    } else {
        return;
    }
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // SAFE: else branch returns
}

function guard_ternary_loop(mysqli $db, array $rows)
{
    $r = is_numeric($_GET['id']) ? mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']) : null; // SAFE
    foreach ($rows as $row) {
        if (!ctype_digit($_GET['p'])) continue;
        mysqli_query($db, "SELECT * FROM t LIMIT " . $_GET['p']); // SAFE: continue guard
    }
}

// 10. A discarded result never guards, also for validator names that might throw (assert*, check*): wrap the call
//     in a guard (`if (!check(...)) { exit; }`) or suppress the line with a reason.
function discarded_assert(mysqli $db)
{
    assert_valid_id($_GET['id']);
    mysqli_query($db, "SELECT * FROM t WHERE id = " . $_GET['id']); // EXPECT: SQL_INJ
}
