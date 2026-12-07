<?php
// FIXTURE-RULES: CMD_INJ, SQL_INJ, PATH_TRAVERSAL, XSS_RAW_HTML, OPEN_REDIRECT, SSRF

// Request objects of the common frameworks are sources; typed arguments and route parameters count.

// Symfony: bags, get(), typed controller argument, attributes
final class SymfonyStyle
{
    public function a(Request $request): void
    {
        system($request->query->get('c')); // EXPECT: CMD_INJ
        system($request->request->get('c')); // EXPECT: CMD_INJ
        system($request->get('c')); // EXPECT: CMD_INJ
        system($request->cookies->get('c')); // EXPECT: CMD_INJ
        system($request->headers->get('X-Cmd')); // EXPECT: CMD_INJ
        system($request->getPathInfo()); // EXPECT: CMD_INJ
        system($request->query->getInt('n'));
        system($request->attributes->get('_route'));
    }

    public function renamed(Request $incoming): void
    {
        system($incoming->query->get('c')); // EXPECT: CMD_INJ
        $all = $incoming->query->all();
        system($all['c']); // EXPECT: CMD_INJ
    }

    public function viaStack(): void
    {
        $req = $this->requestStack->getCurrentRequest();
        system($req->query->get('c')); // EXPECT: CMD_INJ
    }
}

// PSR-7 / Slim / Mezzio / Laminas
final class Psr7Style
{
    public function __invoke(ServerRequestInterface $request, ResponseInterface $response, array $args)
    {
        $q = $request->getQueryParams();
        system($q['cmd']); // EXPECT: CMD_INJ
        $body = $request->getParsedBody();
        system($body['cmd']); // EXPECT: CMD_INJ
        system($request->getAttribute('cmd')); // EXPECT: CMD_INJ
        system($request->getAttribute('user'));
        system($args['cmd']); // EXPECT: CMD_INJ
        system($request->getHeaderLine('X-Cmd')); // EXPECT: CMD_INJ
        system($request->getUri()->getPath()); // EXPECT: CMD_INJ
        system((string) $request->getBody()); // EXPECT: CMD_INJ
        return $response;
    }

    public function other(ServerRequestInterface $r)
    {
        system($r->getQueryParams()['cmd']); // EXPECT: CMD_INJ
    }
}

// Slim closure route
$app->get('/run/{cmd}', function (Request $req, Response $res, array $args) {
    system($args['cmd']); // EXPECT: CMD_INJ
    return $res;
});

// Laravel route closure and controller action arguments
Route::get('/open/{path}', function ($path) {
    readfile($path); // EXPECT: PATH_TRAVERSAL
});

Route::get('/num/{id}', function (int $id) {
    readfile($id);
});

final class ShowController extends Controller
{
    public function show(string $slug)
    {
        return DB::select("SELECT * FROM posts WHERE slug = '$slug'"); // EXPECT: SQL_INJ
    }

    public function showInt(int $id)
    {
        return DB::select("SELECT * FROM posts WHERE id = $id");
    }

    public function store(StorePostRequest $request)
    {
        $data = $request->validated();
        return DB::select('SELECT * FROM posts WHERE a = ' . $data['title']); // EXPECT: SQL_INJ
    }

    private function internal(string $thing)
    {
        return DB::select("SELECT * FROM posts WHERE a = '$thing'");
    }
}

// CodeIgniter 4
final class CiStyle
{
    public function index()
    {
        $id = $this->request->getGet('id');
        system($id); // EXPECT: CMD_INJ
        system($this->request->getPost('p')); // EXPECT: CMD_INJ
        system($this->request->getVar('v')); // EXPECT: CMD_INJ
        system($this->request->getJSON()->cmd); // EXPECT: CMD_INJ
        system($this->input->post('legacy')); // EXPECT: CMD_INJ
    }
}

// Laminas / Zend
final class LaminasStyle extends AbstractActionController
{
    public function indexAction()
    {
        $request = $this->getRequest();
        system($request->getQuery('c')); // EXPECT: CMD_INJ
        system($request->getPost('c')); // EXPECT: CMD_INJ
        system($this->params()->fromQuery('c')); // EXPECT: CMD_INJ
        system($this->params()->fromRoute('c')); // EXPECT: CMD_INJ
    }
}

// Yii2
final class YiiStyle
{
    public function actionRun()
    {
        system(Yii::$app->request->get('c')); // EXPECT: CMD_INJ
        system(Yii::$app->request->post('c')); // EXPECT: CMD_INJ
        $req = Yii::$app->request;
        system($req->getQueryParam('c')); // EXPECT: CMD_INJ
        system($req->getBodyParam('c')); // EXPECT: CMD_INJ
    }
}

// WordPress
function wp_handler(WP_REST_Request $request)
{
    system($request->get_param('c')); // EXPECT: CMD_INJ
    $p = $request->get_json_params();
    system($p['c']); // EXPECT: CMD_INJ
    system($request['c']); // EXPECT: CMD_INJ
    system(wp_unslash($_POST['c'])); // EXPECT: CMD_INJ
    system(sanitize_text_field($_POST['c'])); // EXPECT: CMD_INJ
    system(get_query_var('c')); // EXPECT: CMD_INJ
}

// Laravel: validation result, files, headers
final class LaravelStyle
{
    public function run(Request $request)
    {
        $data = $request->validate(['name' => 'required|string|max:20', 'n' => 'required|integer']);
        system($data['name']); // EXPECT: CMD_INJ
        system($data['n']);
        system($request->file('doc')->getClientOriginalName()); // EXPECT: CMD_INJ
        system($request->header('X-Cmd')); // EXPECT: CMD_INJ
        system($request->email); // EXPECT: CMD_INJ
        system($request->user()->name);
    }
}
