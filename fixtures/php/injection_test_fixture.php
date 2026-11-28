<?php
// FIXTURE-RULES: SQL_INJ, CMD_INJ, CODE_INJECTION, PATH_TRAVERSAL, INSECURE_DESERIALIZATION, XXE

function sql_cases(mysqli $db, PDO $pdo)
{
    $id = $_GET['id'];
    mysqli_query($db, "SELECT * FROM users WHERE id = $id"); // EXPECT: SQL_INJ
    $pdo->query("SELECT * FROM users WHERE name = '" . $_POST['name'] . "'"); // EXPECT: SQL_INJ
    $sql = "DELETE FROM t WHERE id = " . $id;
    $pdo->exec($sql); // EXPECT: SQL_INJ
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); // SAFE: prepared
    $stmt->execute([$id]);
    $n = (int) $_GET['n'];
    $pdo->query("SELECT * FROM t LIMIT $n"); // SAFE: int cast
    $id = intval($id);
    $pdo->query("SELECT * FROM t WHERE id = $id"); // SAFE: reassigned through intval
}

function laravel_sql(Request $request)
{
    DB::select("SELECT * FROM users WHERE email = '" . $request->input('email') . "'"); // EXPECT: SQL_INJ
    User::whereRaw("name = '" . $request->query('q') . "'")->get(); // EXPECT: SQL_INJ
    DB::select('SELECT * FROM users WHERE email = ?', [$request->input('email')]); // SAFE: binding
}

function shell_cases()
{
    $host = $_GET['host'];
    system("ping -c 1 " . $host); // EXPECT: CMD_INJ
    $out = `nslookup $host`; // EXPECT: CMD_INJ
    exec("ping -c 1 " . escapeshellarg($host)); // SAFE: escaped
    shell_exec("uptime"); // SAFE: constant
}

function code_cases()
{
    eval($_POST['code']); // EXPECT: CODE_INJECTION
    $f = create_function('$a', 'return $a;'); // EXPECT: CODE_INJECTION
    $s = preg_replace('/(.*)/e', 'strtoupper("\\1")', $_GET['s']); // EXPECT: CODE_INJECTION
    $t = preg_replace('/a/i', 'b', $_GET['s']); // SAFE: no /e
    eval('return 1;'); // SAFE: constant code
}

function file_cases()
{
    $page = $_GET['page'];
    include $page . '.php'; // EXPECT: PATH_TRAVERSAL
    readfile('/var/data/' . $_GET['file']); // EXPECT: PATH_TRAVERSAL
    unlink($_POST['path']); // EXPECT: PATH_TRAVERSAL
    readfile('/var/data/' . basename($_GET['file'])); // SAFE: basename
    include __DIR__ . '/partials/header.php'; // SAFE: constant
    $body = file_get_contents('php://input'); // SAFE: reading the body
    $allowed = ['a', 'b'];
    $p = $_GET['p'];
    if (in_array($p, $allowed, true)) {
        include $p . '.php'; // SAFE: allow-listed
    }
}

function deser_cases()
{
    $obj = unserialize($_COOKIE['cart']); // EXPECT: INSECURE_DESERIALIZATION
    $obj2 = unserialize(base64_decode($_POST['state'])); // EXPECT: INSECURE_DESERIALIZATION
    $ok = unserialize($_COOKIE['cart'], ['allowed_classes' => false]); // SAFE
    $data = json_decode(file_get_contents('php://input'), true); // SAFE: JSON
}

function xml_cases($xml)
{
    libxml_disable_entity_loader(false); // EXPECT: XXE
    $doc = new DOMDocument();
    $doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD); // EXPECT: XXE
    $doc->loadXML($xml, LIBXML_NONET); // SAFE
}
