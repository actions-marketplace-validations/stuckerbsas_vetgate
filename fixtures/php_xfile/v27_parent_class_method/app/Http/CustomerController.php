<?php
namespace App\Http;

use App\Models\Customer;

class CustomerController
{
    public function find()
    {
        $model = new Customer();
        return $model->whereName($_GET['name']);
    }
}
