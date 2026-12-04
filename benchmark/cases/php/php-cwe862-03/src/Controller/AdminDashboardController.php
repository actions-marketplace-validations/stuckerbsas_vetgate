<?php

namespace App\Controller;

use Symfony\Component\Routing\Annotation\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[Route('/admin')]
#[IsGranted('IS_AUTHENTICATED_FULLY')]
class AdminDashboardController extends AbstractController
{
    #[Route('/', methods: ['GET'])]
    public function index()
    {
        return $this->render('admin/index.html.twig');
    }
}
