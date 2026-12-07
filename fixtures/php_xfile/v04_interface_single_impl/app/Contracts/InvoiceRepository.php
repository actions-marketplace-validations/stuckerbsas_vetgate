<?php
namespace App\Contracts;

interface InvoiceRepository
{
    public function forCustomer($customer);
}
