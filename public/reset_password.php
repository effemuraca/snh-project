<?php
require __DIR__ . '/../app/bootstrap.php';

// FIX: added sanitization and prepared statements to prevent SQL injection (also the token is now hex only)
$rawTokenGet = filter_input(INPUT_GET, 'token', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';
$token = preg_match('/^[A-Fa-f0-9]{32}$/', trim($rawTokenGet)) ? trim($rawTokenGet) : '';

function evaluate_request() : string
{
    global $conn;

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

    $stmt = mysqli_prepare($conn, 'SELECT id, user_id, created_at FROM password_reset_tokens WHERE token = ? LIMIT 1');
    if (!$stmt) {
        security_log('error', 'Database error fetching password reset token.', []);
        return 'An error occurred. Please try again later.';
    }

    mysqli_stmt_bind_param($stmt, 's', $token);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    if (!$result) {
        mysqli_stmt_close($stmt);
        security_log('error', 'Failed to get result for password reset token.', []);
        return 'An error occurred. Please try again later.';
    }
    if (mysqli_num_rows($result) === 0) {
        mysqli_stmt_close($stmt);
        security_log('warning', 'Password reset attempt with invalid token.', [
            'token_state' => $token ? 'provided' : 'missing',
        ]);
        return 'Invalid or expired reset token.';
    }

    $row = mysqli_fetch_assoc($result);
    if (new DateTime($row['created_at']) < (new DateTime("-5 minutes"))) {
        mysqli_stmt_close($stmt);
        security_log('warning', 'Password reset attempt with expired token.', [
            'token_id' => $row['id'],
        ]);
        return 'Invalid or expired reset token.';
    }
    mysqli_stmt_close($stmt);

    $delete = mysqli_prepare($conn, 'DELETE FROM password_reset_tokens WHERE id = ?');
    if (!$delete) {
        security_log('error', 'Database error preparing password reset token deletion.', [
            'token_id' => $row['id'],
        ]);
        return 'An error occurred. Please try again later.';
    }
    
    mysqli_stmt_bind_param($delete, 'i', $row['id']);
    mysqli_stmt_execute($delete);
    if (mysqli_stmt_affected_rows($delete) === 0) {
        mysqli_stmt_close($delete);
        security_log('error', 'Failed to delete password reset token after use.', [
            'token_id' => $row['id'],
        ]);
        return 'An error occurred. Please try again later.';
    }
    mysqli_stmt_close($delete);

    // FIX: added hashing of passwords using Argon2id
    try {
        $hashedPassword = hash_password_secure($password);
    } catch (RuntimeException $exception) {
        security_log('error', 'Password hashing failed during reset.', [
            'user_id' => $row['user_id'],
        ]);
        return 'An error occurred. Please try again later.';
    }
    
    $update = mysqli_prepare($conn, 'UPDATE users SET password = ? WHERE id = ?');
    if (!$update) {
        security_log('error', 'Database error preparing password update.', [
            'user_id' => $row['user_id'],
        ]);
        return 'An error occurred. Please try again later.';
    }

    mysqli_stmt_bind_param($update, 'si', $hashedPassword, $row['user_id']);
    mysqli_stmt_execute($update);
    if (mysqli_stmt_affected_rows($update) === 0) {
        mysqli_stmt_close($update);
        security_log('error', 'Failed to update password during reset.', [
            'user_id' => $row['user_id'],
        ]);
        return 'An error occurred. Please try again later.';
    }
    mysqli_stmt_close($update);

    // FIX: added secure_session_destroy to log out any existing sessions
    security_log('info', 'Password reset completed.', [
        'user_id' => $row['user_id'],
    ]);
    secure_session_destroy();
    redirect_to('login.php');
    exit;
}

$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $message = evaluate_request();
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
            <p class="error flash"><?php echo $message; ?></p>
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
