<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_no_login();

// FIX: added function to handle user registration with security improvements
function evaluate_request(): array
{
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $username = sanitize_string($_POST['username'] ?? '', 'username');
    $email = filter_var(trim($_POST['email'] ?? ''), FILTER_VALIDATE_EMAIL);
    $password = sanitize_string($_POST['password'] ?? '', 'password');
    $passwordConfirm = sanitize_string($_POST['password_confirm'] ?? '', 'password');

    if (!$username || !$email || !$password || !$passwordConfirm) {
        return ['type' => 'error', 'text' => 'All fields are required.'];
    }

    if ($password !== $passwordConfirm) {
        return ['type' => 'error', 'text' => 'Passwords do not match.'];
    }

    if (!is_password_strong($password)) {
        return ['type' => 'error', 'text' => 'Password must be at least 10 characters long and include at least one uppercase letter, one lowercase letter, one number, and one special character.'];
    }

    try {
        // Verify username uniqueness
        if (db_check_username_exists($username)) {
            security_log('warning', 'Registration attempt with existing username.', [
                'username_attempt' => $username,
                'email_used' => $email,
            ]);
            return ['type' => 'error', 'text' => 'Username already exists.'];
        }
        
        // Verify email uniqueness
        if (db_check_email_exists($email)) {
            security_log('warning', 'Registration attempt with existing email.', [
                'email_attempt' => $email,
            ]);
            send_email($email, 'AlertReg', null);
            return ['type' => 'info', 'text' => 'A confirmation email has been sent to your email address.'];
        }
        
        // FIX: added hashing of passwords using Argon2id
        try {
            $hashedPassword = hash_password_secure($password);
        } catch (RuntimeException $exception) {
            security_log('error', 'Password hashing failed during registration.', [
                'username_attempt' => $username,
            ]);
            return ['type' => 'error', 'text' => 'Something went wrong.'];
        }
        
        $user_id = db_register_user($username, $email, $hashedPassword);
        
        if (!is_int($user_id) || $user_id <= 0) {
            security_log('error', 'Unable to retrieve user id inserted into DB during registration.', [
                            'user' => $username,
                            'email' => $email,
                        ]);
            return ['type' => 'error', 'text' => 'Something went wrong.'];
        }

        security_log('info', 'New unverified user registration completed.', [
            'user_id' => $user_id,
            'user' => $username,
            'email' => $email,
        ]);

        $token = db_create_user_token($user_id, TOKEN_PURPOSE_VERIFY_REGISTRATION);
        if (!$token) {
            security_log('error', 'Could not create or insert the verification token, possibly for an already existing one.', [
                'user_id' => $user_id,
                'user' => $username,
                'email' => $email,
            ]);
            return ['type' => 'error', 'text' => 'Something went wrong.'];
        }
        if (!send_email($email, 'VerifyReg', $token)) {
            security_log('error', 'Error during send email for registration verification.', [
                'user_id' => $user_id,
                'username' => $username,
                'email' => $email,
            ]);
            return ['type' => 'error', 'text' => 'Something went wrong.'];
        }
        security_log('info', 'Confirmation email sent for registration verification.', [
                'user_id' => $user_id,
                'username' => $username,
                'email' => $email,
            ]);
        return ['type' => 'success', 'text' => 'A confirmation email has been sent to your email address.'];
    } catch (Exception $e) {
        return ['type' => 'error', 'text' => 'Something went wrong.'];
    }
}

$message = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $message = evaluate_request();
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
        <!-- FIX: Added front-end validation to ensure passwords have a strong format and match -->
        <form method="POST" class="auth-form" id="registerForm">
            <label>Username</label>
            <input type="text" name="username" pattern=".{3,32}" title="Username must be between 3 and 32 characters." required>
            <p class="form-hint"> Must be between 3 and 32 characters, included.</p>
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
