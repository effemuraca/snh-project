<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

require_no_login();

// Validate token and set new password.
function evaluate_request() : array
{
    $password = sanitize_string($_POST['password'] ?? '', 'password');
    $passwordConfirm = sanitize_string($_POST['password_confirm'] ?? '', 'password');
    
    if (empty($password) || empty($passwordConfirm)) {
        return ['type' => 'error', 'text' => 'All fields are required.'];
    } elseif ($password !== $passwordConfirm) {
        return ['type' => 'error', 'text' => 'Passwords do not match.'];
    } elseif (!is_password_strong($password)) {
        return ['type' => 'error', 'text' => 'Password must be at least 10 characters long and include at least one uppercase letter, one lowercase letter, one number, and one special character.'];
    }

    $rawTokenPost = $_POST['token'] ?? '';
    $token = sanitize_hex_token($rawTokenPost);
    if (!$token) {
        security_log('warning', 'Password reset attempt with wrongly formatted token.', [
            'token_state' => $rawTokenPost ? 'invalid' : 'missing',
        ]);
        return ['type' => 'error', 'text' => 'Invalid or expired reset token.'];
    }

    try {
        $user_id = db_get_user_id_from_user_token($token, TOKEN_PURPOSE_RESET_PASSWORD);
        if ($user_id === -1) {
            security_log('warning', 'Password reset attempt with invalid token.', [
                'token_state' => $token ? 'provided' : 'missing',
            ]);
            return ['type' => 'error', 'text' => 'Invalid or expired reset token.'];
        }

        // Token is one-time use.
        if (!db_delete_user_token($token, TOKEN_PURPOSE_RESET_PASSWORD)) {
            throw new InternalException('error', 'Failed to delete used password reset token during password reset.', [
                'user_id' => $user_id,
            ]);
        }

        // Hash new password.
        try {
            $hashedPassword = password_hash($password, PASSWORD_ARGON2ID);
        } catch (Exception $e) {
            throw new InternalException('error', 'Password hashing failed during password reset.', [
                'user_id' => $user_id,
            ]);
        }

        if (!db_update_user_password($user_id, $hashedPassword)) {
            throw new InternalException('error', 'Failed to update user password during password reset.', [
                'user_id' => $user_id,
            ]);
        }

        security_log('info', 'Password reset completed.', [
            'user_id' => $user_id,
        ]);
        return ['type' => 'success', 'text' => 'Password has been successfully reset.'];
        
    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during password reset.', [
            'user_id' => $user_id ?? 'unknown',
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during password reset.', [
            'user_id' => $user_id ?? 'unknown',
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
}

// Sanitize the token from the query string (hex-only tokens).
$rawTokenGet = $_GET['token'] ?? '';
$token = sanitize_hex_token($rawTokenGet);
if (!$token) {
    $token = '';
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Password reset blocked due to invalid CSRF token.', []);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
    }
}

$pageTitle = 'Set New Password';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="auth-shell">
    <div class="auth-card">
        <h1>Choose a new password</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <!-- Client-side helper: checks password strength and match. -->
        <form method="POST" class="auth-form" id="resetPasswordForm">
            <?php add_anti_csrf_token_field(); ?>
            <label>New Password</label>
            <input type="password"
                   name="password"
                   id="resetPassword"
                   pattern="(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 uppercase, 1 lowercase, 1 number, 1 special character"
                   required>
            <p class="form-hint">Must be at least 10 characters and include one uppercase letter, one number, and one special character.</p>
            <label>Confirm New Password</label>
            <input type="password" name="password_confirm" id="resetPasswordConfirm" required>
            <button type="submit">Save password</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Go to login page</a>
        </div>
    </div>
</main>

<script src="assets/js/reset_password.js"></script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
