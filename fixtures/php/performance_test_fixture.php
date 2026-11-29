<?php
// FIXTURE-RULES: DEEP_NESTING, HIGH_COMPLEXITY, NESTED_LOOP_SAME_COLLECTION, QUERY_IN_LOOP, LOOP_INVARIANT_WORK, LINEAR_LOOKUP_IN_LOOP
// DEEP_NESTING / HIGH_COMPLEXITY are focus quality; the four loop rules are focus performance.
namespace App\Services;

use App\Models\User;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Http;

class PerfService
{
    const ALLOWED = ['a', 'b'];

    public function deep($a, $items)
    {
        if ($a > 0) {
            foreach ($items as $x) {
                while ($a > 0) {
                    try {
                        if ($x) { // EXPECT: DEEP_NESTING
                            $a--;
                        }
                    } catch (\Exception $e) {
                    }
                }
            }
        }
    }

    public function shallow($a)
    {
        if ($a == 1) {
        } elseif ($a == 2) {
        } elseif ($a == 3) {
        } elseif ($a == 4) {
        } else if ($a == 5) {
            if ($a) {
            }
        }
    }

    public function complex($a) // EXPECT: HIGH_COMPLEXITY
    {
        if ($a == 1 && $a > 0) return 1;
        if ($a == 2 || $a < 0) return 2;
        if ($a == 3) return 3;
        if ($a == 4) return 4;
        if ($a == 5) return 5;
        if ($a == 6) return 6;
        if ($a == 7) return 7;
        if ($a == 8) return 8;
        if ($a == 9) return 9;
        if ($a == 10) return 10;
        if ($a == 11) return 11;
        if ($a == 12) return 12;
        return $a > 13 ? 13 : 14;
    }

    public function simple($a)
    {
        return $a ? 1 : 2;
    }

    public function pairs($orders, $users)
    {
        foreach ($orders as $a) {
            foreach ($orders as $b) { // EXPECT: NESTED_LOOP_SAME_COLLECTION
                if ($a->id !== $b->id) {
                }
            }
            foreach ($users as $u) {
            }
        }
        $n = count($orders);
        for ($i = 0; $i < $n; $i++) {
            foreach ($orders as $o) {
            }
        }
    }

    public function nPlusOne($ids, \PDO $pdo, $wpdb)
    {
        $all = User::whereIn('id', $ids)->get();
        foreach ($ids as $id) {
            $u = User::find($id); // EXPECT: QUERY_IN_LOOP
        }
        foreach ($ids as $id) {
            $row = $pdo->query("SELECT * FROM t WHERE id = " . (int) $id); // EXPECT: QUERY_IN_LOOP
        }
        foreach ($ids as $id) {
            $r = $wpdb->get_row("SELECT 1"); // EXPECT: QUERY_IN_LOOP
        }
        foreach ($ids as $id) {
            $resp = Http::get("https://api.example.com/u/$id"); // EXPECT: QUERY_IN_LOOP
        }
        $stmt = $pdo->prepare("INSERT INTO t (id) VALUES (?)");
        foreach ($ids as $id) {
            $stmt->execute([$id]);
            $v = Arr::first($all);
        }
        $all->each(function ($u) {
            $u->load('posts');
            $p = User::where('parent_id', $u->id)->first(); // EXPECT: QUERY_IN_LOOP
        });
        foreach (User::all() as $u) {
        }
        foreach (array_chunk($ids, 100) as $chunk) {
            $rows = User::whereIn('id', $chunk)->get();
        }
        foreach ($ids as $id) {
            $q = $wpdb->prepare("SELECT 1 WHERE id = %d", $id);
            $o = Order::find($id);
        }
    }

    public function invariant($names, $s)
    {
        $csv = '';
        foreach ($names as $n) {
            $csv .= $n . ',';
            if (preg_match('/^x/', $n)) {
            }
        }
        for ($i = 0; $i < count($names); $i++) { // EXPECT: LOOP_INVARIANT_WORK
        }
        for ($i = 0; $i < strlen($s); $i++) { // EXPECT: LOOP_INVARIANT_WORK
        }
        $len = count($names);
        for ($i = 0; $i < $len; $i++) {
        }
        return $csv;
    }

    public function lookups($items, $ids)
    {
        $seen = [];
        $small = ['x', 'y'];
        $set = array_flip($ids);
        foreach ($items as $x) {
            if (in_array($x->id, $ids)) { // EXPECT: LINEAR_LOOKUP_IN_LOOP
            }
            if (!in_array($x->id, $seen, true)) { // EXPECT: LINEAR_LOOKUP_IN_LOOP
                $seen[] = $x->id;
            }
            if (in_array($x->kind, ['a', 'b'])) {
            }
            if (in_array($x->kind, $small)) {
            }
            if (in_array($x->kind, self::ALLOWED)) {
            }
            if (isset($set[$x->id])) {
            }
        }
        if (in_array(3, $ids)) {
        }
    }
}
