<?php

namespace App\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Annotation\Route;

class CommentController
{
    #[Route('/comments', methods: ['POST'])]
    public function create(Request $request): JsonResponse
    {
        $this->repo->save($request->request->get('text'));
        return new JsonResponse(['ok' => true], 201);
    }
}
