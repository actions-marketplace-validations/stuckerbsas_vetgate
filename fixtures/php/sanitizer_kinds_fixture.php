<?php
// FIXTURE-RULES: SQL_INJ, CMD_INJ, PATH_TRAVERSAL, SSRF, OPEN_REDIRECT, XSS_RAW_HTML, REGEX_INJECTION, LDAP_INJ, INSECURE_DESERIALIZATION

// An escaper protects the sink class it was made for. Used for another class the value is still request data.

function sql_wrong_html($conn)
{
    return mysqli_query($conn, "SELECT * FROM t WHERE name = '" . htmlspecialchars($_GET['n']) . "'"); // EXPECT: SQL_INJ
}

function sql_wrong_shell($conn)
{
    return mysqli_query($conn, "SELECT * FROM t WHERE name = " . escapeshellarg($_GET['n'])); // EXPECT: SQL_INJ
}

function sql_escape_without_quotes($conn)
{
    // escaping does nothing for a number position
    return mysqli_query($conn, "SELECT * FROM t WHERE id = " . mysqli_real_escape_string($conn, $_GET['id'])); // EXPECT: SQL_INJ
}

function sql_escape_wrong_quote_pair($conn)
{
    return mysqli_query($conn, "SELECT * FROM t WHERE id = '" . addslashes($_GET['id']) . " AND x = 1"); // EXPECT: SQL_INJ
}

function sql_escape_quoted($conn)
{
    return mysqli_query($conn, "SELECT * FROM t WHERE name = '" . mysqli_real_escape_string($conn, $_GET['n']) . "'");
}

function sql_escape_quoted_sprintf($conn)
{
    $v = addslashes($_GET['n']);
    return mysqli_query($conn, sprintf("SELECT * FROM t WHERE name = '%s'", $v));
}

function sql_escape_quoted_interpolated($conn)
{
    $v = mysqli_real_escape_string($conn, $_GET['n']);
    return mysqli_query($conn, "SELECT * FROM t WHERE name = '$v'");
}

function sql_pdo_quote_whole($pdo)
{
    return $pdo->query('SELECT * FROM t WHERE name = ' . $pdo->quote($_GET['n']));
}

function sql_numeric_cast($conn)
{
    return mysqli_query($conn, 'SELECT * FROM t WHERE id = ' . (int) $_GET['id']);
}

function sql_filter_email_is_not_a_sanitizer($conn)
{
    return mysqli_query($conn, "SELECT * FROM t WHERE mail = '" . filter_var($_GET['m'], FILTER_VALIDATE_EMAIL) . "'"); // EXPECT: SQL_INJ
}

function sql_filter_int($conn)
{
    return mysqli_query($conn, 'SELECT * FROM t WHERE id = ' . filter_var($_GET['id'], FILTER_VALIDATE_INT));
}

function sql_named_helper($conn, $helper)
{
    return mysqli_query($conn, "SELECT * FROM t WHERE name = '" . $helper->escapeHtml($_GET['n']) . "'"); // EXPECT: SQL_INJ
}

function cmd_wrong_html()
{
    system('ls ' . htmlspecialchars($_GET['d'])); // EXPECT: CMD_INJ
}

function cmd_wrong_basename()
{
    system('cat ' . basename($_GET['f'])); // EXPECT: CMD_INJ
}

function cmd_wrong_sql_escape($conn)
{
    system('ls ' . mysqli_real_escape_string($conn, $_GET['d'])); // EXPECT: CMD_INJ
}

function cmd_shellarg()
{
    system('ls ' . escapeshellarg($_GET['d']));
}

function path_wrong_html()
{
    return file_get_contents('/srv/data/' . htmlspecialchars($_GET['f'])); // EXPECT: PATH_TRAVERSAL
}

function path_wrong_shellarg()
{
    return file_get_contents('/srv/data/' . escapeshellarg($_GET['f'])); // EXPECT: PATH_TRAVERSAL
}

function path_basename()
{
    return file_get_contents('/srv/data/' . basename($_GET['f']));
}

function path_prefix_check_is_path_only()
{
    $p = realpath('/srv/data/' . $_GET['f']);
    if ($p === false || strpos($p, '/srv/data/') !== 0) {
        return null;
    }
    system('wc -c ' . $p); // EXPECT: CMD_INJ
    return file_get_contents($p);
}

function ssrf_wrong_html()
{
    return curl_init(htmlspecialchars($_GET['u'])); // EXPECT: SSRF
}

function ssrf_urlencode_is_not_validation()
{
    return curl_init(urlencode($_GET['u'])); // EXPECT: SSRF
}

function redirect_wrong_html()
{
    header('Location: ' . htmlspecialchars($_GET['u'])); // EXPECT: OPEN_REDIRECT
}

function redirect_urlencode()
{
    header('Location: ' . urlencode($_GET['u'])); // EXPECT: OPEN_REDIRECT
}

function redirect_esc_url()
{
    wp_redirect(esc_url($_GET['u'])); // EXPECT: OPEN_REDIRECT
}

function redirect_filter_url()
{
    header('Location: ' . filter_var($_GET['u'], FILTER_VALIDATE_URL)); // EXPECT: OPEN_REDIRECT
}

function redirect_local_only_checked()
{
    $u = $_GET['u'];
    if (!str_starts_with($u, '/') || str_starts_with($u, '//') || str_starts_with($u, '/\\')) {
        return;
    }
    header('Location: ' . $u);
}

function local_only_check_is_redirect_only()
{
    $u = $_GET['u'];
    if (!str_starts_with($u, '/') || str_starts_with($u, '//') || str_starts_with($u, '/\\')) {
        return;
    }
    echo $u; // EXPECT: XSS_RAW_HTML
    system($u); // EXPECT: CMD_INJ
}

function xss_wrong_addslashes()
{
    echo addslashes($_GET['n']); // EXPECT: XSS_RAW_HTML
}

function xss_wrong_basename()
{
    echo basename($_GET['n']); // EXPECT: XSS_RAW_HTML
}

function xss_wrong_shellarg()
{
    echo escapeshellarg($_GET['n']); // EXPECT: XSS_RAW_HTML
}

function xss_decoded_again()
{
    echo html_entity_decode(htmlspecialchars($_GET['n'])); // EXPECT: XSS_RAW_HTML
}

function xss_one_branch_only($flag)
{
    $v = $flag ? htmlspecialchars($_GET['a']) : $_GET['a'];
    echo $v; // EXPECT: XSS_RAW_HTML
}

function xss_escaped()
{
    echo htmlspecialchars($_GET['n']);
    echo esc_html($_GET['m']);
}

function regex_wrong_html()
{
    return preg_match('/' . htmlspecialchars($_GET['p']) . '/', 'subject'); // EXPECT: REGEX_INJECTION
}

function regex_wrong_sql($conn)
{
    return preg_match('/' . addslashes($_GET['p']) . '/', 'subject'); // EXPECT: REGEX_INJECTION
}

function regex_quoted()
{
    return preg_match('/' . preg_quote($_GET['p'], '/') . '/', 'subject');
}

function ldap_wrong_html($ds)
{
    return ldap_search($ds, 'dc=example,dc=org', '(uid=' . htmlspecialchars($_GET['u']) . ')'); // EXPECT: LDAP_INJ
}

function ldap_wrong_dn_flag($ds)
{
    return ldap_search($ds, 'dc=example,dc=org', '(uid=' . ldap_escape($_GET['u'], '', LDAP_ESCAPE_DN) . ')'); // EXPECT: LDAP_INJ
}

function ldap_filter_flag($ds)
{
    return ldap_search($ds, 'dc=example,dc=org', '(uid=' . ldap_escape($_GET['u'], '', LDAP_ESCAPE_FILTER) . ')');
}

function ldap_no_flag_escapes_everything($ds)
{
    return ldap_search($ds, 'dc=example,dc=org', '(uid=' . ldap_escape($_GET['u']) . ')');
}

function deser_wrong_html()
{
    return unserialize(htmlspecialchars($_GET['d'])); // EXPECT: INSECURE_DESERIALIZATION
}
