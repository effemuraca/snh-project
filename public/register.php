<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

require_no_login();

// Process registration request.
function evaluate_request() : array
{
    // Validate inputs.
    $username = sanitize_string($_POST['username'] ?? '', 'username');
    
    $email_input = $_POST['email'] ?? '';
    if (!is_string($email_input)) {
        $email_input = '';
    }
    $email = filter_var(trim($email_input), FILTER_VALIDATE_EMAIL);

    $password = sanitize_string($_POST['password'] ?? '', 'password');
    $passwordConfirm = sanitize_string($_POST['password_confirm'] ?? '', 'password');

    if (empty($username) || empty($email) || empty($password) || empty($passwordConfirm)) {
        return ['type' => 'error', 'text' => 'All fields are required.'];
    }
    if ($password !== $passwordConfirm) {
        return ['type' => 'error', 'text' => 'Passwords do not match.'];
    }
    if (!is_password_strong($password)) {
        return ['type' => 'error', 'text' => 'Password must be at least 10 characters long and include at least one uppercase letter, one lowercase letter, one number, and one special character.'];
    }

    try {
        // Hash password securely.
        try {
            $hashedPassword = hash_password_secure($password);
        } catch (RuntimeException $exception) {
            throw new InternalException('error', 'Password hashing failed during registration.', [
                'username_attempt' => $username,
            ]);
        }
        
        $user_id = null;
        try {
            $user_id = db_register_user($username, $email, $hashedPassword);
            if (!is_int($user_id) || $user_id <= 0) {
                throw new InternalException('error', 'Registration insert failed without DB error.', [
                    'username_attempt' => $username,
                    'email_used' => $email,
                ]);
            }
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() !== 1062) {
                throw $e;
            }
            if (str_contains($e->getMessage(), 'username')) {
                security_log('warning', 'Registration attempt with existing username.', [
                    'username_attempt' => $username,
                    'email_used' => $email,
                ]);
                return ['type' => 'error', 'text' => 'Username already exists.'];
            } elseif (str_contains($e->getMessage(), 'email')) {
                // Ignore existing email error to prevent enumeration.
                security_log('warning', 'Registration attempt with existing email.', [
                    'email_attempt' => $email,
                ]);
                if (!send_email($email, 'AlertReg', null)) {
                    security_log('error', 'Failed to send alert email for existing email during registration.', [
                        'email_attempt' => $email,
                    ]);
                }
                return ['type' => 'success', 'text' => 'A confirmation email has been sent to your email address.'];
            }
        }

        $token = db_create_user_token($user_id, TOKEN_PURPOSE_VERIFY_REGISTRATION);
        if (!$token) {
            throw new InternalException('error', 'Failed to create verification token for user registration.', [
                'user_id' => $user_id,
                'username' => $username,
                'email' => $email,
            ]);
        }
        if (!send_email($email, 'VerifyReg', $token)) {
            throw new InternalException('error', 'Failed to send verification email during registration.', [
                'user_id' => $user_id,
                'username' => $username,
                'email' => $email,
            ]);
        }

        security_log('info', 'New unverified user registration completed.', [
            'user_id' => $user_id,
            'username' => $username,
            'email' => $email,
        ]);
        return ['type' => 'success', 'text' => 'A confirmation email has been sent to your email address.'];
    
    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during user registration.', [
            'username_attempt' => $username,
            'email_attempt' => $email,
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during user registration.', [
            'username_attempt' => $username,
            'email_attempt' => $email,
            'error' => $e->getMessage(),
        ]);
    }
    return ['type' => 'error', 'text' => 'An error occurred. Please try again later.'];
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Registration blocked due to invalid CSRF token.', [
            'email' => $_POST['email'] ?? '',
        ]);
        $message = ['type' => 'error', 'text' => 'Invalid request. Please try again.'];
    } else {
        $message = evaluate_request();
    }
}

$pageTitle = 'Register';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="auth-shell">
    <div class="auth-card">
        <h1>Create account</h1>
        <?php include __DIR__ . '/../partials/message.php'; ?>
        <!-- Client-side helper: checks password strength and match. -->
        <form method="POST" class="auth-form" id="registerForm">
            <?php add_anti_csrf_token_field(); ?>
            <label>Username</label>
            <input type="text" name="username" pattern=".{3,32}" title="Username must be between 3 and 32 characters." required>
            <p class="form-hint">Must be between 3 and 32 characters.</p>
            <label>Email</label>
            <input type="email" name="email" required>
            <label>Password</label>
            <input type="password"
                   name="password"
                   id="registerPassword"
                   pattern="(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 lowercase, 1 uppercase, 1 number, 1 special character"
                   required>
            <p class="form-hint">Must be at least 10 characters and include one lowercase letter, one uppercase letter, one number, and one special character.</p>
            <label>Confirm Password</label>
            <input type="password" name="password_confirm" id="registerPasswordConfirm" required>
            <button type="submit">Register</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>

<script src="assets/js/register.js"></script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
