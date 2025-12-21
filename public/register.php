<?php
require __DIR__ . '/../app/bootstrap.php';
require_no_login();

$message = '';

// FIX: added function to handle user registration with security improvements
function register_user(string $rawUsername, string $rawEmail, string $rawPassword, string $rawPasswordConfirm): string {
    $username = preg_match('/^[A-Za-z0-9_\-]{3,50}$/', trim($rawUsername)) ? trim($rawUsername) : null;
    $email = filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);
    $password = trim($rawPassword);
    $passwordConfirm = trim($rawPasswordConfirm);

    if (!$username || !$email || $password === '' || $passwordConfirm === '') {
        return 'All fields are required.';
    }

    if ($password !== $passwordConfirm) {
        return 'Passwords do not match.';
    }

    try {
        // FIX: added hashing of passwords using Argon2id
        try {
            $hashedPassword = hash_password_secure($password);
        } catch (RuntimeException $exception) {
            security_log('error', 'Password hashing failed during registration.', [
                'username_attempt' => $username,
            ]);
            return 'Something went wrong.';
        }

        // Verify email uniqueness
        if (db_check_email_exists($email)) {
            security_log('warning', 'Registration attempt with existing email.', [
                'email_attempt' => $email,
            ]);
            send_email($email, 'AlertReg', null, null);
            return 'A confirmation email has been sent to your email address.';
        }

        // Verify username uniqueness
        if (db_check_username_exists($username)) {
            security_log('warning', 'Registration attempt with existing username.', [
                'username_attempt' => $username,
                'email_used' => $email,
            ]);
            return 'Username already exists.';
        }

        $user_id = db_register_user($username, $email, $hashedPassword);
        
        if (!$user_id) {
            security_log('error', 'Unable to retrieve user id inserted into DB during registration.', [
                            'user' => $username,
                            'email' => $email,
                        ]);
            return 'Something went wrong.';
        }

        security_log('info', 'New unverified user registration completed.', [
            'user_id' => $user_id,
            'user' => $username,
            'email' => $email,
        ]);

        $token = db_create_verification_token($user_id);
        if (!$token) {
            security_log('error', 'Could not create or insert the verification token, possibly for an already existing one.', [
                'user_id' => $user_id,
                'user' => $username,
                'email' => $email,
            ]);
            return 'Something went wrong.';
        }
        if (!send_email($email, 'VerifyReg', $token)) {
                security_log('error', 'Error during send email for registration verification.', [
                    'user_id' => $user_id,
                    'username' => $username,
                    'email' => $email,
                ]);
            return 'Something went wrong.';
        }
        security_log('info', 'Confirmation email sent for registration verification.', [
                'user_id' => $user_id,
                'username' => $username,
                'email' => $email,
            ]);
        return 'A confirmation email has been sent to your email address.';
    } catch (Exception $e) {
        return 'Something went wrong.';
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawUsername = filter_input(INPUT_POST, 'username', FILTER_UNSAFE_RAW) ?? '';
    $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
    $rawPasswordConfirm = filter_input(INPUT_POST, 'password_confirm') ?? '';

    try {
        $message = register_user($rawUsername, $rawEmail, $rawPassword, $rawPasswordConfirm);
    } catch (Exception $e) {
        security_log('error', 'Unhandled error during registration.', [
            'email_attempt' => $rawEmail,
            'error' => $e->getMessage(),
        ]);
        $message = 'Something went wrong.';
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
        <?php if ($message): ?>
            <p class="error flash"><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <!-- FIX: Added front-end validation to ensure passwords have a strong format and match -->
        <form method="POST" class="auth-form" id="registerForm">
            <label>Username</label>
            <p class="form-hint"> Must be between 3 and 50 characters, included.</p>
            <input type="text" name="username" required>
            <label>Email</label>
            <input type="email" name="email" required>
            <label>Password</label>
            <p class="form-hint">Must be at least 10 characters and include one uppercase letter, one number, and one special character.</p>
            <input type="password"
                   name="password"
                   id="registerPassword"
                   pattern="(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}"
                   title="At least 10 chars with 1 uppercase, 1 number, 1 special character"
                   required>
            <label>Confirm Password</label>
            <input type="password" name="password_confirm" id="registerPasswordConfirm" required>
            <button type="submit">Register</button>
        </form>
        <div class="auth-links">
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>

<script>
(function () {
    var form = document.getElementById('registerForm');
    if (!form) { return; }
    var password = document.getElementById('registerPassword');
    var confirm = document.getElementById('registerPasswordConfirm');

    function validateMatch() {
        if (confirm.value && password.value !== confirm.value) {
            confirm.setCustomValidity('Passwords must match.');
        } else {
            confirm.setCustomValidity('');
        }
    }

    password.addEventListener('input', validateMatch);
    confirm.addEventListener('input', validateMatch);
    form.addEventListener('submit', validateMatch);
})();
</script>

<?php include __DIR__ . '/../partials/footer.php'; ?>
