<?php

namespace App\Controller;

use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Annotation\Route;

class GoController
{
    #[Route('/go', methods: ['GET'])]
    public function go(Request $request): RedirectResponse
    {
        $to = $request->query->get('to');
        return new RedirectResponse($to);
    }
}
