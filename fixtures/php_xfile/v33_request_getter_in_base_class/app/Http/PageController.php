<?php
namespace App\Http;
use Illuminate\Support\Facades\DB;
class PageController extends BaseController
{
    public function show()
    {
        $slug = $this->param('slug');
        return DB::select("SELECT * FROM pages WHERE slug = '$slug'"); // EXPECT: SQL_INJ
    }
}
