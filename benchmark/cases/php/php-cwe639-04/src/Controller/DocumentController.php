<?php

namespace App\Controller;

use App\Entity\Document;
use Symfony\Component\Routing\Annotation\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[IsGranted('ROLE_USER')]
class DocumentController extends AbstractController
{
    #[Route('/documents/{id}', methods: ['GET'])]
    public function show(int $id)
    {
        $doc = $this->em->getRepository(Document::class)->find($id);
        return $this->json($doc);
    }
}
