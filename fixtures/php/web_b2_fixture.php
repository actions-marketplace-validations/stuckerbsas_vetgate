<?php
// FIXTURE-RULES: MASS_ASSIGNMENT_ROLE, UNSAFE_FILE_UPLOAD, WEBSHELL_PATTERN
namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class RegisterController extends Controller
{
    public function register(Request $request)
    {
        $user = User::create([
            'email' => $request->input('email'),
            'password' => bcrypt($request->input('password')),
            'role' => $request->input('role'), // EXPECT: MASS_ASSIGNMENT_ROLE
        ]);
        return response()->json($user);
    }

    public function signup(Request $request)
    {
        return User::forceCreate($request->all()); // EXPECT: MASS_ASSIGNMENT_ROLE
    }

    public function registerSafe(Request $request)
    {
        return User::create(['email' => $request->input('email'), 'role' => 'user']);
    }

    public function avatar(Request $request)
    {
        $file = $request->file('avatar');
        $file->move(public_path('avatars'), $file->getClientOriginalName()); // EXPECT: UNSAFE_FILE_UPLOAD
    }

    public function avatarSafe(Request $request)
    {
        $request->validate(['avatar' => 'required|mimes:jpg,png|max:2048']);
        $request->file('avatar')->storeAs('avatars', uniqid() . '.png');
    }
}

function legacy_upload()
{
    $name = basename($_FILES['f']['name']);
    move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $name); // EXPECT: UNSAFE_FILE_UPLOAD
}

function hidden()
{
    $c = base64_decode('ZWNobyAxOw==');
    eval($c); // EXPECT: WEBSHELL_PATTERN
    eval(gzinflate(base64_decode('S03OyFdIVMgvTi0qy8xLBwA='))); // EXPECT: WEBSHELL_PATTERN
}

class ProfileController extends Controller
{
    public function update(Request $request, $id)
    {
        User::where('id', $id)->update(['role' => $request->input('role')]); // EXPECT: MASS_ASSIGNMENT_ROLE
    }

    public function search(Request $request)
    {
        return User::where('role', $request->input('role'))->get();
    }
}

function dvwa_upload()
{
    $target_path = "hackable/uploads/";
    $target_path .= basename($_FILES['uploaded']['name']);
    move_uploaded_file($_FILES['uploaded']['tmp_name'], $target_path); // EXPECT: UNSAFE_FILE_UPLOAD
}
