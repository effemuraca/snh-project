<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

require_no_login();

// Process login request and check lockouts.
function evaluate_request() : array
{
    $email_input = $_POST['email'] ?? '';
    if (!is_string($email_input)) {
        $email_input = '';
    }
    $email = filter_var(trim($email_input), FILTER_VALIDATE_EMAIL);
    $password = sanitize_string($_POST['password'] ?? '', 'password');

    if (empty($email) || empty($password)) {
        return ['type' => 'error', 'text' => 'Wrong format or missing fields.'];
    }

    try {
        $user = db_get_verified_user_by_email($email);
        if (empty($user)) {
            // Use generic error to prevent user enumeration.
            return ['type' => 'error', 'text' => 'Invalid credentials or too many failed attempts.'];
        }

        // Block login if user is locked out.
        if (!empty($user['locked_until']) && strtotime($user['locked_until']) > time()) {
            security_log('warning', 'Blocked user tried to login.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
            return ['type' => 'error', 'text' => 'Invalid credentials or too many failed attempts.'];
        }

        if (!empty($user['password']) && verify_password_secure($password, $user['password'])) {
            db_delete_failed_login($user['id']);

            // Store minimal user data in session.
            $allowedFields = [
                'id',
                'username',
                'email',
                'is_premium',
                'is_admin',
            ];
            $user = array_intersect_key($user, array_flip($allowedFields));
            login_user($user);

            security_log('info', 'User logged in.', ['user' => $user['email']]);
            redirect_to('dashboard.php');
        }

        security_log('warning', 'User failed to login due to incorrect password.', [
            'user_id' => $user['id'],
            'email' => $email,
        ]);

        if (!db_record_failed_login($user['id'])) {
            throw new InternalException('error', 'Failed to record failed login attempt.', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);
        }

        $failed_attempts = db_count_failed_logins($user['id'], FAILED_ATTEMPTS_WINDOW);

        if (!is_int($failed_attempts) || $failed_attempts < 0) {
            throw new InternalException('error', 'Could not retrieve failed login attempts.', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);
        }

        if ($failed_attempts >= MAX_FAILED_ATTEMPTS_LOGIN) {
            $lockUntil = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
            if (!db_lock_user($user['id'], $lockUntil)) {
                throw new InternalException('error', 'Could not update user lock status during failed login.', [
                    'user_id' => $user['id'],
                    'email' => $email,
                ]);
            }
            
            security_log('warning', 'User account locked due to too many failed login attempts.', [
                'user_id' => $user['id'],
                'email' => $email,
                'locked_until' => $lockUntil,
            ]);

            if (!send_email($email, 'LoginLock', null)) {
                security_log('error', 'Failed to send account lock email during login.', [
                    'user_id' => $user['id'],
                    'email' => $email,
                ]);
            }
        }
        
        return ['type' => 'error', 'text' => 'Invalid credentials or too many failed attempts.'];

    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during login.', [
            'email' => $email,
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during login.', [
            'email' => $email,
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
}

$message = null;

// Process the form only on POST.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Login blocked due to invalid CSRF token.', [
            'email' => $_POST['email'] ?? '',
        ]);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
    }
}

$pageTitle = 'Login';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="auth-shell">
    <div class="auth-card">
        <h1>Welcome back</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <form method="POST" class="auth-form">
            <?php add_anti_csrf_token_field(); ?>
            <label>Email</label>
            <input type="email" name="email" title="Enter your email address" required>
            <label>Password</label>
            <input type="password" name="password" title="Enter your password" required>
            <button type="submit">Login</button>
        </form>
        <div class="auth-links">
            <a href="register.php">Create account</a>
            <a href="forgot_password.php">Forgot password?</a>
        </div>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
