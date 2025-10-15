<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Carbon\Carbon;
use Exception;

class ForgotPasswordController extends Controller
{
    public function sendOtp(Request $request)
    {
        try {
            $request->validate(['email' => 'required|email']);
            $user = User::where('email', $request->email)->first();

            if (!$user) {
                return response()->json(['message' => 'User not found'], 404);
            }

            $otp = rand(100000, 999999);
            $user->otp = $otp;
            $user->otp_expires_at = Carbon::now()->addMinutes(10);
            $user->save();

            Mail::raw("Your OTP is: $otp (valid for 10 minutes)", function ($message) use ($user) {
                $message->to($user->email)
                        ->subject('Password Reset OTP');
            });

            return response()->json(['message' => 'OTP sent to your email'], 200);

        } catch (Exception $e) {
            return response()->json(['error' => 'Failed to send OTP', 'details' => $e->getMessage()], 500);
        }
    }

    public function verifyOtp(Request $request)
    {
        try {
            $request->validate([
                'email' => 'required|email',
                'otp' => 'required',
            ]);

            $user = User::where('email', $request->email)
                ->where('otp', $request->otp)
                ->where('otp_expires_at', '>', Carbon::now())
                ->first();

            if (!$user) {
                return response()->json(['message' => 'Invalid or expired OTP'], 400);
            }

            return response()->json(['message' => 'OTP verified successfully'], 200);

        } catch (Exception $e) {
            return response()->json(['error' => 'Failed to verify OTP', 'details' => $e->getMessage()], 500);
        }
    }

    public function resetPassword(Request $request)
    {
        try {
            $request->validate([
                'email' => 'required|email',
                'otp' => 'required',
                'password' => 'required|min:6|confirmed',
            ]);

            $user = User::where('email', $request->email)
                ->where('otp', $request->otp)
                ->where('otp_expires_at', '>', Carbon::now())
                ->first();

            if (!$user) {
                return response()->json(['message' => 'Invalid or expired OTP'], 400);
            }

            $user->password = Hash::make($request->password);
            $user->otp = null;
            $user->otp_expires_at = null;
            $user->save();

            return response()->json(['message' => 'Password reset successful'], 200);

        } catch (Exception $e) {
            return response()->json(['error' => 'Failed to reset password', 'details' => $e->getMessage()], 500);
        }
    }
}

