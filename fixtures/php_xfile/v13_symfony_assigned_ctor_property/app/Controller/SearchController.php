<?php
namespace App\Controller;

use App\Service\SearchService;
use Symfony\Component\HttpFoundation\Request;

class SearchController
{
    private $search;

    public function __construct(SearchService $search)
    {
        $this->search = $search;
    }

    public function results(Request $request)
    {
        return $this->search->lookup($request->query->get('term'));
    }
}
