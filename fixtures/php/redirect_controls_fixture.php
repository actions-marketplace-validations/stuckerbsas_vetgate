<?php
// FIXTURE-RULES: OPEN_REDIRECT

// Redirect controls a careful developer uses (safe) and the near-misses that must still report.

final class RedirSafe
{
    private string $next = '';
    private array $cfg = [];

    public function parsed(Request $request)
    {
        $t = $request->query->get('next');
        $host = parse_url($t, PHP_URL_HOST);
        if (in_array($host, ['example.com', 'www.example.com'], true)) {
            return redirect($t);
        }
        return redirect('/');
    }

    public function parsedOwn(Request $request)
    {
        $t = $request->input('next');
        $h = parse_url($t, PHP_URL_HOST);
        if ($h === $request->getHost()) {
            return redirect($t);
        }
        return redirect('/');
    }

    public function relativeOnly(Request $request)
    {
        $t = $request->input('next', '/');
        if (!str_starts_with($t, '/') || str_starts_with($t, '//') || str_starts_with($t, "/\x5c")) {
            $t = '/';
        }
        return redirect($t);
    }

    public function relativeGuard(Request $request)
    {
        $t = $request->input('next', '/');
        if ($t[0] !== '/' || (isset($t[1]) && ($t[1] === '/' || $t[1] === "\x5c"))) {
            return redirect('/');
        }
        return redirect($t);
    }

    public function mapLookup(Request $request)
    {
        $map = ['home' => '/home', 'cart' => '/cart'];
        $key = $request->input('to');
        $target = $map[$key] ?? '/';
        return redirect($target);
    }

    public function viaProperty(Request $request)
    {
        $this->next = $request->input('next');
        $host = parse_url($this->next, PHP_URL_HOST);
        if ($host !== null && !in_array($host, ['example.com'], true)) {
            $this->next = '/';
        }
        return redirect($this->next);
    }

    public function viaHelper(Request $request)
    {
        return redirect($this->clean($request->input('next')));
    }

    private function clean(string $u): string
    {
        $h = parse_url($u, PHP_URL_HOST);
        return in_array($h, ['example.com'], true) ? $u : '/';
    }

    public function viaThrow(Request $request)
    {
        $u = $request->input('next');
        $this->assertLocal($u);
        return redirect($u);
    }

    private function assertLocal(string $u): void
    {
        if (!str_starts_with($u, '/') || str_starts_with($u, '//')) {
            throw new \InvalidArgumentException('bad');
        }
    }

    public function earlyReturn(Request $request)
    {
        $u = $request->input('next');
        if (!in_array(parse_url($u, PHP_URL_HOST), ['example.com'], true)) {
            return redirect('/');
        }
        return redirect($u);
    }

    public function routeBased(Request $request)
    {
        return redirect()->route('profile', ['id' => $request->input('id')]);
    }

    public function routeHelper(Request $request)
    {
        return redirect(route('profile', ['id' => $request->input('id')]));
    }

    public function toRoute(Request $request)
    {
        return to_route($request->input('r'));
    }

    public function intended(Request $request)
    {
        return redirect()->intended($request->input('next'));
    }

    public function symfony(Request $request)
    {
        return $this->redirect($this->generateUrl('x', ['id' => $request->query->get('id')]));
    }

    public function wp(Request $request)
    {
        wp_safe_redirect($request->get_param('next'));
        wp_safe_redirect(wp_unslash($_GET['next']));
    }

    public function dto(Request $request)
    {
        $d = ['next' => $request->input('next')];
        $d['next'] = '/' . ltrim($d['next'], "/\x5c");
        return redirect($d['next']);
    }

    public function urlGen(Request $request)
    {
        return redirect(url('/p/' . $request->input('p')));
    }

    public function validated(Request $request)
    {
        $data = $request->validate(['next' => 'required|url|in:https://a.example,https://b.example']);
        return redirect($data['next']);
    }

    public function filterVar(Request $request)
    {
        $u = filter_var($request->input('next'), FILTER_VALIDATE_URL);
        return redirect('/x');
    }
}


final class RedirVuln
{
    private string $next = '';

    public function startsSlashOnly(Request $request)
    {
        $t = $request->input('next', '/');
        if (!str_starts_with($t, '/')) {
            $t = '/';
        }
        return redirect($t); // EXPECT: OPEN_REDIRECT
    }

    public function parsedNotCompared(Request $request)
    {
        $t = $request->input('next');
        $host = parse_url($t, PHP_URL_HOST);
        log_it($host);
        return redirect($t); // EXPECT: OPEN_REDIRECT
    }

    public function otherValueChecked(Request $request)
    {
        $t = $request->input('next');
        $other = $request->input('other');
        if (in_array(parse_url($other, PHP_URL_HOST), ['example.com'], true)) {
            return redirect($t); // EXPECT: OPEN_REDIRECT
        }
    }

    public function viaProp(Request $request)
    {
        $this->next = $request->input('next');
        return $this->go();
    }

    private function go()
    {
        return redirect($this->next); // EXPECT: OPEN_REDIRECT
    }

    public function dtoLead(Request $request)
    {
        $d = ['next' => $request->input('next')];
        return redirect($d['next']); // EXPECT: OPEN_REDIRECT
    }

    public function suffix(Request $request)
    {
        return redirect($request->input('next') . '/done'); // EXPECT: OPEN_REDIRECT
    }

    public function weakHost(Request $request)
    {
        $t = $request->input('next');
        if (strpos($t, 'example.com') !== false) {
            return redirect($t); // EXPECT: OPEN_REDIRECT
        }
    }
}
