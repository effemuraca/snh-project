<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    $attackDetected = log_if_attack_pattern($rawEmail, 'email', 'forgot_password');
    $email = $attackDetected ? null : filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);
    if ($email) {
        $userFound = false;
        $stmt = mysqli_prepare($conn, 'SELECT id FROM users WHERE email = ? LIMIT 1');
        if ($stmt) {
            mysqli_stmt_bind_param($stmt, 's', $email);
            mysqli_stmt_execute($stmt);
            $result = mysqli_stmt_get_result($stmt);
            if ($result && mysqli_num_rows($result) === 1) {
                $user = mysqli_fetch_assoc($result);
                $userFound = true;
                $token = bin2hex(random_bytes(16));
                mysqli_stmt_close($stmt);

                $insert = mysqli_prepare($conn, 'INSERT INTO password_reset_tokens (user_id, token, created_at) VALUES (?, ?, NOW())');
                if ($insert) {
                    mysqli_stmt_bind_param($insert, 'is', $user['id'], $token);
                    mysqli_stmt_execute($insert);
                    mysqli_stmt_close($insert);
                    send_reset_email($email, $token);
                    security_log('info', 'Password reset token issued.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
                }
            } else {
                mysqli_stmt_close($stmt);
            }
        }
        if (!$userFound) {
            security_log('notice', 'Password reset requested for unknown email.', [
                'email' => $email,
            ]);
        }
    } else {
        if (!$attackDetected) {
            security_log('notice', 'Password reset requested for unknown email.', [
                'email' => trim((string)$rawEmail) ?: 'missing',
            ]);
        }
    }
    $message = 'If the email exists, a reset link has been sent.';
}
$pageTitle = 'Reset Password';
$bodyClass = 'auth-body';
$hideNav = true;
include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Reset password</h1>
        <?php if ($message): ?>
            <p class="flash"><?php echo $message; ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
            <label>Email</label>
            <input type="email" name="email" required>
            <button type="submit">Send link</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
