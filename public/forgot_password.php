<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_no_login();

// FIX
function evaluate_request() : string
{
    global $conn;

    $email = trim($_POST['email'] ?? '');
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'A valid email address is required.';
    }

    try {
        $user = db_get_user_by_email($email);
        if (!$user) {
            security_log('notice', 'Password reset requested for unknown username.', [
                'email' => $email,
            ]);
            return 'Reset link sent to ' . htmlspecialchars($email, ENT_QUOTES, 'UTF-8') . '.';
        } else if (!$user['is_verified']) {
            security_log('notice', 'Password reset requested for unverified account.', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);
            return 'Reset link sent to ' . htmlspecialchars($email, ENT_QUOTES, 'UTF-8') . '.';
        }

        $token = db_create_verification_token($user['id']);
        if (!$token) {
            security_log('error', 'Password reset requested but failed to create verification token.', [
                'email' => $email,
            ]);
            throw new Exception('Could not create verification token.');
        }

        if (!send_email($user['email'], 'ResetPwd', $token)) {
            security_log('error', 'Password reset requested but failed to send email.', [
                'email' => $email,
            ]);
            throw new Exception('Email sending failed.');
        }

        security_log('info', 'Password reset token issued.', [
            'user_id' => $user['id'],
            'email' => $email,
        ]);
        return 'Reset link sent to ' . htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') . '.';

    } catch (Exception $e) {
        return 'An error occurred. Please try again later.';
    }
}

$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $message = evaluate_request();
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
            <p class="flash"><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>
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
