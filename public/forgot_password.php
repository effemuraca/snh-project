<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

require_no_login();

// Process password reset request.
function evaluate_request() : array
{
    $email_input = $_POST['email'] ?? '';
    if (!is_string($email_input)) {
        $email_input = '';
    }
    $email = trim($email_input);
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return ['type' => 'error', 'text' => 'A valid email address is required.'];
    }

    try {
        $user = db_get_user_by_email($email);
        if (!$user) {
            // Use generic response to prevent user enumeration.
            security_log('notice', 'Password reset requested for unknown username.', [
                'email' => $email,
            ]);
            return ['type' => 'success', 'text' => 'Reset link sent to ' . $email . '.'];
        } else if (!$user['is_verified']) {
            // Treat unverified users like unknown ones.
            security_log('notice', 'Password reset requested for unverified account.', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);
            return ['type' => 'success', 'text' => 'Reset link sent to ' . $email . '.'];
        }

        $token = db_create_user_token($user['id'], TOKEN_PURPOSE_RESET_PASSWORD);
        if (!$token) {
            throw new InternalException('error', 'Failed to create reset token', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);
        }

        if (!send_email($user['email'], 'ResetPwd', $token)) {
            throw new InternalException('error', 'Failed to send reset password email', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);
        }

        security_log('info', 'Password reset token issued.', [
            'user_id' => $user['id'],
            'email' => $email,
        ]);
        return ['type' => 'success', 'text' => 'Reset link sent to ' . $user['email'] . '.'];

    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during password reset.', [
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during password reset.', [
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Password reset blocked due to invalid CSRF token.', [
            'email' => $_POST['email'] ?? '',
        ]);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
    }
}

$pageTitle = 'Reset Password';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="auth-shell">
    <div class="auth-card">
        <h1>Reset password</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <form method="POST" class="auth-form">
            <?php add_anti_csrf_token_field(); ?>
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
