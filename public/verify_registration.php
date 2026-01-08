<?php
require_once __DIR__ . '/../app/bootstrap.php';

function evaluate_request() : array
{
    $token = sanitize_hex_token($_GET['token'] ?? '');
    if (!$token) {
        return ['type' => 'error', 'text' => 'Invalid or expired token.'];
    }

    try {
        $userId = db_get_user_id_from_user_token($token, TOKEN_PURPOSE_VERIFY_REGISTRATION);
        if (!is_int($userId) || $userId <= 0) {
            security_log('error', 'No verification token found in the DB.', [
                'token_fragment' => substr($token, 0, 5) . '...'
            ]);
            return ['type' => 'error', 'text' => 'Invalid or expired token.'];
        }

        if (!db_verify_user($userId)) {
            security_log('error', 'Could not update user verified status on DB.', [
                'user_id' => $userId,
            ]);
            return ['type' => 'error', 'text' => 'Something went wrong, try again.'];
        }

        security_log('info', 'New user registration completed and verified.', [
            'user_id' => $userId,
        ]);

        if (!db_delete_user_token($token, TOKEN_PURPOSE_VERIFY_REGISTRATION)) {
            security_log('error', 'Failed to delete verification token used to verify registration.', [
                'user_id' => $userId,
            ]);
        }

        return ['type' => 'success', 'text' => 'Account successfully registered.'];
    } catch (Exception $e) {
        return ['type' => 'error', 'text' => 'Invalid or expired token.'];
    }
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $message = evaluate_request();
}

$pageTitle = 'Verify Registration';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="auth-shell">
    <div class="auth-card">
        <h1>Registration status:</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <div class="auth-links">
            <a href="login.php">Go to login page</a>
        </div>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
