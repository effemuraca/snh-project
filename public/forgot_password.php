<?php
require __DIR__ . '/../app/bootstrap.php';

function retrieve_user_by_email(string $email) : ?array
{
    global $conn;
    $stmt = null;
    $user = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE email = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $email);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) > 0) {
            $user = mysqli_fetch_assoc($result);
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error fetching user by email.', [
            'email' => $email,
        ]);
        throw new Exception('Database error');
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return $user;
}

// FIX
function evaluate_request() : string
{
    global $conn;

    $email = trim(filter_input(INPUT_POST, 'email') ?? '');
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'A valid email address is required.';
    }

    try {
        $user = retrieve_user_by_email($email);
        if (!$user) {
            security_log('notice', 'Password reset requested for unknown username.', [
                'email' => $email,
            ]);
            return 'Reset link sent to ' . htmlspecialchars($user['email'], ENT_QUOTES, 'UTF-8') . '.';
        }

        $token = create_verification_token($user['id']);
        if (!$token) {
            throw new Exception('Could not create verification token.');
        }

        send_reset_email($user['email'], $token);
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
