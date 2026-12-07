<?php
// FIXTURE-RULES: SQL_INJ, PATH_TRAVERSAL

// Route parameters of an action are request data only when they can be arbitrary text.
final class ItemController extends Controller
{
    public function byInt(int $id)
    {
        return DB::select('SELECT * FROM t WHERE id = ' . $id);
    }

    public function byNullableInt(?int $id)
    {
        return DB::select('SELECT * FROM t WHERE id = ' . $id);
    }

    public function byBool(bool $flag)
    {
        return DB::select('SELECT * FROM t WHERE f = ' . $flag);
    }

    public function byModel(Item $item)
    {
        return DB::select('SELECT * FROM t WHERE n = ' . $item->name);
    }

    public function byEnum(Status $status)
    {
        return DB::select('SELECT * FROM t WHERE s = ' . $status->value);
    }

    public function byFloat(float $price)
    {
        return DB::select('SELECT * FROM t WHERE p = ' . $price);
    }

    public function byString(string $slug)
    {
        return DB::select('SELECT * FROM t WHERE s = ' . $slug); // EXPECT: SQL_INJ
    }

    public function untyped($slug)
    {
        readfile('/data/' . $slug); // EXPECT: PATH_TRAVERSAL
    }

    public function union(int|string $key)
    {
        return DB::select('SELECT * FROM t WHERE k = ' . $key); // EXPECT: SQL_INJ
    }

    public function nullableString(?string $slug = null)
    {
        return DB::select('SELECT * FROM t WHERE s = ' . $slug); // EXPECT: SQL_INJ
    }
}

// Not an HTTP controller: its parameters are not request data.
final class FileController
{
    public function open(string $name)
    {
        readfile('/data/' . $name);
    }
}
