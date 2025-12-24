<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';
$error = '';
$success = '';

$rawToken = filter_input(INPUT_GET, 'token', FILTER_SANITIZE_FULL_SPECIAL_CHARS) ?? '';

function process_verification(string $rawToken) : string {
    $token = preg_match('/^[A-Fa-f0-9]{64}$/', trim($rawToken)) ? trim($rawToken) : '';
    if ($token === '') {
        return 'Invalid or expired token.';
    }

    try {
        $userId = db_get_user_id_from_token($token);
        if (!is_int($userId) || $userId <= 0) {
            security_log('error', 'No verification token found in the DB.', [
                'token_fragment' => substr($token, 0, 5) . '...'
            ]);
            return 'Invalid or expired token.';
        }

        if (!db_verify_user($userId)) {
            security_log('error', 'Could not update user verified status on DB.', [
                'user_id' => $userId,
            ]);
            return 'Something went wrong, try again.';
        }

        security_log('info', 'New user registration completed and verified.', [
            'user_id' => $userId,
        ]);

        if (!db_delete_verification_token($token)) {
            security_log('error', 'Failed to delete verification token used to verify registration.', [
                'user_id' => $userId,
            ]);
        }

        return 'Account succeessfully registered.';
    } catch (Exception $e) {
        return 'Invalid or expired token.';
    }
}


if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    try {
        $message = process_verification($rawToken);
        if ($message === 'Account succeessfully registered.') {
            $success = $message;
        } else {
            $error = $message;
        }
    } catch (Exception $e) {
        security_log('error', 'Unhandled error during registration verification.', [
            'error' => $e->getMessage(),
        ]);
        $message = 'Invalid or expired token.';
    }
}

$pageTitle = 'Verify Registration';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="auth-shell">
    <div class="auth-card">
        <h1>Registration status:</h1>
        <?php if ($error): ?>
            <div class="error" style="color: var(--danger); margin-bottom: 1rem;"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>
        <?php if ($success): ?>
            <div class="success" style="color: var(--accent); margin-bottom: 1rem;"><?php echo htmlspecialchars($success); ?></div>
        <?php endif; ?>
    </div>
    <div class="auth-links">
        <a href="register.php">Return to registration page</a>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
