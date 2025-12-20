<?php
require __DIR__ . '/../app/bootstrap.php';

// FIX: added sanitization and prepared statements to prevent SQL injection (also the token is now hex only)
$rawTokenGet = filter_input(INPUT_GET, 'token', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
$token = preg_match('/^[A-Fa-f0-9]{32}$/', trim($rawTokenGet)) ? trim($rawTokenGet) : '';

function evaluate_request() : string
{
    $password = trim(filter_input(INPUT_POST, 'password') ?? '');
    $passwordConfirm = trim(filter_input(INPUT_POST, 'password_confirm') ?? '');
    if ($password === '' || $passwordConfirm === '') {
        return 'All fields are required.';
    } elseif ($password !== $passwordConfirm) {
        return 'Passwords do not match.';
    }

    $rawTokenPost = filter_input(INPUT_POST, 'token', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
    $token = preg_match('/^[A-Fa-f0-9]{32}$/', trim($rawTokenPost)) ? trim($rawTokenPost) : null;
    if (!$token) {
        security_log('warning', 'Password reset attempt with missing or invalid token.', [
            'token_state' => $rawTokenPost ? 'invalid' : 'missing',
        ]);
        return 'Invalid or expired reset token.';
    }

    try {
        $row = db_get_password_reset_token($token);

        if (!$row) {
            security_log('warning', 'Password reset attempt with invalid token.', [
                'token_state' => $token ? 'provided' : 'missing',
            ]);
            return 'Invalid or expired reset token.';
        }

        if (new DateTime($row['created_at']) < (new DateTime("-5 minutes"))) {
            security_log('warning', 'Password reset attempt with expired token.', [
                'token_id' => $row['id'],
            ]);
            return 'Invalid or expired reset token.';
        }

        if (!db_delete_password_reset_token($row['id'])) {
            throw new Exception('No rows affected');
        }

        // FIX: added hashing of passwords using Argon2id
        try {
            $hashedPassword = hash_password_secure($password);
        } catch (RuntimeException $exception) {
            security_log('error', 'Password hashing failed during reset.', [
                'user_id' => $row['user_id'],
            ]);
            return 'An error occurred. Please try again later.';
        }
        
        if (!db_update_user_password($row['user_id'], $hashedPassword)) {
            throw new Exception('No rows affected');
        }

        // FIX: added secure_session_destroy to log out any existing sessions
        security_log('info', 'Password reset completed.', [
            'user_id' => $row['user_id'],
        ]);
        secure_session_destroy();
        redirect_to('login.php');
        exit;
    } catch (Exception $e) {
        return 'An error occurred. Please try again later.';
    }
}

$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $message = evaluate_request();
    } catch (Exception $e) {
        security_log('error', 'Unhandled error during password reset.', [
            'error' => $e->getMessage(),
        ]);
        $message = 'An error occurred. Please try again later.';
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
        <?php if ($message): ?>
            <p class="error flash"><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <!-- FIX: Added front-end validation to ensure passwords have a strong format and match -->
        <form method="POST" class="auth-form" id="resetPasswordForm">
            <input type="hidden" name="token" value="<?php echo htmlspecialchars($token, ENT_QUOTES, 'UTF-8'); ?>">
            <label>New Password</label>
            <p class="form-hint">Must be at least 10 characters and include one uppercase letter, one number, and one special character.</p>
            <input type="password"
                   name="password"
                   id="resetPassword"
                   pattern="(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 uppercase, 1 number, 1 special character"
                   required>
            <label>Confirm New Password</label>
            <input type="password" name="password_confirm" id="resetPasswordConfirm" required>
            <button type="submit">Save password</button>
        </form>
    </div>
</main>

<script>
(function () {
    var form = document.getElementById('resetPasswordForm');
    if (!form) { return; }
    var password = document.getElementById('resetPassword');
    var confirm = document.getElementById('resetPasswordConfirm');

    function validateMatch() {
        if (confirm.value && password.value !== confirm.value) {
            confirm.setCustomValidity('Passwords must match.');
        } else {
            confirm.setCustomValidity('');
        }
    }

    password.addEventListener('input', validateMatch);
    confirm.addEventListener('input', validateMatch);
    form.addEventListener('submit', validateMatch);
})();
</script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
