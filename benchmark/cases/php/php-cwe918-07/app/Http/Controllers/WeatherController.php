<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

class WeatherController extends Controller
{
    public function city(Request $request)
    {
        $city = $request->query('city');
        $res = Http::get('https://api.weather.example.com/v2/current', ['q' => $city]);
        return $res->json();
    }
}
