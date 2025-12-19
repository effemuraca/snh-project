<?php
require __DIR__ . '/../app/bootstrap.php';

// FIX
function evaluate_request() : string
{
    global $conn;
    // FIX: added sanitization and prepared statements to prevent SQL injection
    // $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    // $attackDetected = log_if_attack_pattern($rawEmail, 'email', 'forgot_password');
    // $email = $attackDetected ? null : filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);

    $username = trim(filter_input(INPUT_POST, 'username') ?? '');
    if ($username === '') {
        return 'Username is required.';
    }

    $stmt = mysqli_prepare($conn, 'SELECT email, id FROM users WHERE username = ? LIMIT 1');
    if (!$stmt) {
        security_log('error', 'Database error fetching user for password reset.', [
            'username' => $username,
        ]);
        return 'An error occurred. Please try again later.';
    }

    mysqli_stmt_bind_param($stmt, 's', $username);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    if (!$result) {
        mysqli_stmt_close($stmt);
        security_log('error', 'Failed to get result for user fetch during password reset.', [
            'username' => $username,
        ]);
        return 'An error occurred. Please try again later.';
    }
    if (mysqli_num_rows($result) === 0) {
        mysqli_stmt_close($stmt);
        security_log('notice', 'Password reset requested for unknown username.', [
            'username' => $username,
        ]);
        return 'Reset link sent to ' . htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') . '.';
    }
    $user = mysqli_fetch_assoc($result);
    mysqli_stmt_close($stmt);
    
    $token = bin2hex(random_bytes(16));
    $insert = mysqli_prepare($conn, 'INSERT INTO password_reset_tokens (user_id, token, created_at) VALUES (?, ?, NOW())');
    if (!$insert) {
        security_log('error', 'Database error inserting password reset token.', [
            'user_id' => $user['id'],
            'username' => $username,
        ]);
        return 'An error occurred. Please try again later.';
    }
    
    mysqli_stmt_bind_param($insert, 'is', $user['id'], $token);
    mysqli_stmt_execute($insert);
    if (mysqli_stmt_affected_rows($insert) === 0) {
        mysqli_stmt_close($insert);
        security_log('error', 'Failed to insert password reset token.', [
            'user_id' => $user['id'],
            'username' => $username,
        ]);
        return 'An error occurred. Please try again later.';
    }
    mysqli_stmt_close($insert);

    send_reset_email($user['email'], $token);
    security_log('info', 'Password reset token issued.', [
        'user_id' => $user['id'],
        'username' => $username,
    ]);
    return 'Reset link sent to ' . htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') . '.';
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
            <p class="flash"><?php echo $message; ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
            <label>Username</label>
            <input type="text" name="username" required>
            <button type="submit">Send link</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
