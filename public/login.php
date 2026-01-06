<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_no_login();

function authenticate(string $rawEmail, string $rawPassword): array|string {

    $email = filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);
    $password = sanitize_string($rawPassword, 'password');
    $allowedFields = [
        'id',
        'username',
        'email',
        'is_premium',
        'is_admin',
    ];

    if (empty($email) || !$password) {
        return 'Wrong format or missing fields.';
    }

    try {
        $user = db_get_verified_user_by_email($email);
        if (empty($user)) {
            // Don't reveal that the user doesn't exist
            return 'Invalid credentials or too many failed attempts.';
        }

        // FIX: check locked account and failed login logic
        if (!empty($user['locked_until']) && strtotime($user['locked_until']) > time()) {
            security_log('warning', 'Blocked user tried to login.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
            return 'Invalid credentials or too many failed attempts.';
        }

        if (empty($user['password']) || !verify_password_secure($password, $user['password'])) {

            security_log('warning', 'User failed to login due to incorrect password.', [
                'user_id' => $user['id'],
                'email' => $email,
            ]);

            if (!db_record_failed_login($user['id'])) {
                security_log('error', 'Could not insert user login failed attempt.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
                return 'Invalid credentials or too many failed attempts.';
            }

            $failed_attempts = db_count_failed_logins($user['id'], FAILED_ATTEMPTS_WINDOW);

            if (!is_int($failed_attempts) || $failed_attempts < 0) {
                security_log('error', 'Could not retrieve user login failed attempts.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
                return 'Invalid credentials or too many failed attempts.';
            }

            if ($failed_attempts >= MAX_FAILED_ATTEMPTS_LOGIN) {
                $lockUntil = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
                if (!db_lock_user($user['id'], $lockUntil)) {
                    security_log('error', 'Could not update user lock status during failed login.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
                    return 'Invalid credentials or too many failed attempts.';
                }

                $token = db_create_verification_token($user['id']);
                if (!$token) {
                    security_log('error', 'Could not create or insert the verification token, possibly for an already existing one.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
                    return 'Invalid credentials or too many failed attempts.';
                }
                if (!send_email($email, 'LoginLock', $token)) {
                    security_log('error', 'Error during send email for login lock.', [
                        'user_id' => $user['id'],
                        'email' => $email,
                    ]);
                }
                security_log('info', 'Email for login lock sent.', [
                    'user_id' => $user['id'],
                    'email' => $email,
                ]);
            }
            
            return 'Invalid credentials or too many failed attempts.';
        } else {
            if (!db_delete_failed_login($user['id'])) {
                security_log('info', 'No failed logins found.', [
                    'user_id' => $user['id'],
                    '$email' => $email,
                ]);
            } else {
                security_log('info', 'User\'s failed logins deleted.', [
                    'user_id' => $user['id'],
                    'email' => $email,
                ]);
            }
        }

        return array_intersect_key($user, array_flip($allowedFields));
    } catch (Exception $e) {
        return 'An error occurred. Please try again later.';
    }
}

$error = '';

// FIX: added sanitization and prepared statements to prevent SQL injection
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawEmail = $_POST['email'] ?? '';
    $rawPassword = $_POST['password'] ?? '';

    try {
        $result = authenticate($rawEmail, $rawPassword);

        if (is_string($result)) {
            $error = $result;
            $attemptedUser = $rawEmail ?: 'missing';
            security_log('warning', 'Failed login attempt.', ['user_attempt' => $attemptedUser]);
        } else {
            login_user($result);
            security_log('info', 'User logged in.', ['user' => $result['email']]);
            redirect_to('dashboard.php');
        }
    } catch (Exception $e) {
        security_log('error', 'Unhandled error during login.', [
            'error' => $e->getMessage(),
        ]);
        $error = 'An error occurred. Please try again later.';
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
        <?php if ($error): ?>
            <p class="error flash"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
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
