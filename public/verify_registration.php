<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

// Validate registration token.
function evaluate_request() : array
{
    $token = sanitize_hex_token($_GET['token'] ?? '');
    if (empty($token)) {
        security_log('error', 'Registration verification attempt with wrongly formatted token.', [
            'token_state' => empty($_GET['token'] ?? '') ? 'missing' : 'invalid',
        ]);
        return ['type' => 'error', 'text' => 'Invalid or expired token.'];
    }

    try {
        $userId = db_get_user_id_from_user_token($token, TOKEN_PURPOSE_VERIFY_REGISTRATION);
        if ($userId <= 0) {
            security_log('error', 'Registration verification attempt with invalid token.', []);
            return ['type' => 'error', 'text' => 'Invalid or expired token.'];
        }

        if (!db_verify_user($userId)) {
            throw new InternalException('error', 'Failed to verify user during registration verification.', [
                'user_id' => $userId,
            ]);
        }

        if (!db_delete_user_token($token, TOKEN_PURPOSE_VERIFY_REGISTRATION)) {
            throw new InternalException('error', 'Failed to delete verification token during registration verification.', [
                'user_id' => $userId,
            ]);
        }

        security_log('info', 'New user registration completed and verified.', [
            'user_id' => $userId,
        ]);
        return ['type' => 'success', 'text' => 'Account successfully registered.'];

    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during registration verification.', [
            'user_id' => $userId ?? null,
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during registration verification.', [
            'user_id' => $userId ?? null,
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'Something went wrong, try again.'];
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
