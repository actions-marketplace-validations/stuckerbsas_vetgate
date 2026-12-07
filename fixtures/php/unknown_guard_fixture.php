<?php
// FIXTURE-RULES: OPEN_REDIRECT, SQL_INJ

// A same-file guard helper the engine cannot judge: the finding stays but drops to low.
final class UnknownGuard
{
    public function a(Request $request)
    {
        $u = $request->input('next');
        $this->guard($u);
        return redirect($u); // EXPECT: OPEN_REDIRECT
    }

    public function b(Request $request)
    {
        $u = $request->input('id');
        if (!$this->allowed($u)) {
            return null;
        }
        DB::select('SELECT * FROM t WHERE id = ' . $u); // EXPECT: SQL_INJ
    }

    private function guard(string $u): void
    {
        if ($this->blocked($u)) {
            throw new RuntimeException('no');
        }
    }

    private function allowed(string $u): bool
    {
        return $this->registry->has($u);
    }
}
