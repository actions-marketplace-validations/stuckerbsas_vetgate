<?php
// FIXTURE-RULES: SSRF, OPEN_REDIRECT, XSS_RAW_HTML, CERT_VALIDATION_DISABLED, EXCEPTION_DETAILS_IN_RESPONSE

function fetch_cases(Request $request)
{
    $url = $_GET['url'];
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url); // EXPECT: SSRF
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // EXPECT: CERT_VALIDATION_DISABLED
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2); // SAFE
    $page = file_get_contents('http://' . $_GET['host'] . '/status'); // EXPECT: SSRF
    $res = Http::get($request->input('callback')); // EXPECT: SSRF
    $api = file_get_contents('https://api.example.com/items?q=' . urlencode($_GET['q'])); // SAFE: fixed host
    $c2 = curl_init('https://api.example.com/users/' . $_GET['id']); // SAFE: fixed host
    $ctx = stream_context_create(['ssl' => ['verify_peer' => false]]); // EXPECT: CERT_VALIDATION_DISABLED
}

function redirect_cases(Request $request)
{
    header('Location: ' . $_GET['next']); // EXPECT: OPEN_REDIRECT
    $next = $request->query('next');
    return redirect($next); // EXPECT: OPEN_REDIRECT
}

function redirect_safe()
{
    header('Location: /login?next=' . urlencode($_GET['next'])); // SAFE: relative path
    header('Location: /dashboard'); // SAFE
    return redirect('/home'); // SAFE
    return new RedirectResponse('/account'); // SAFE: relative
}

function redirect_response_cases()
{
    return new RedirectResponse($_GET['next']); // EXPECT: OPEN_REDIRECT
}

function output_cases()
{
    $name = $_GET['name'];
    echo "Hello " . $name; // EXPECT: XSS_RAW_HTML
    print $_POST['comment']; // EXPECT: XSS_RAW_HTML
    echo htmlspecialchars($name, ENT_QUOTES); // SAFE: escaped
    echo json_encode(['name' => $name]); // SAFE: JSON
    echo (int) $_GET['page']; // SAFE: int
    printf('<b>%s</b>', $_GET['q']); // EXPECT: XSS_RAW_HTML
}

function error_cases()
{
    try {
        run();
    } catch (Exception $e) {
        echo $e->getTraceAsString(); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
        error_log($e->getTraceAsString()); // SAFE: logged
        return response()->json(['error' => 'internal']); // SAFE
    }
}
?>
<p>Hi <?= $_GET['who'] ?></p> <!-- EXPECT: XSS_RAW_HTML -->
<p><?= htmlspecialchars($_GET['who']) ?></p> <!-- SAFE -->

