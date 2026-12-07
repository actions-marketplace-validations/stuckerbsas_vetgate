<?php
namespace App\Http\Controllers;

use App\Search\SearchFilter;
use App\Search\ProductSearch;
use Illuminate\Http\Request;

class CatalogController
{
    public function index(Request $request, ProductSearch $search)
    {
        $filter = new SearchFilter();
        $filter->term = $request->input('q');
        return $search->run($filter);
    }
}
