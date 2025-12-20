<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';

// FIX: added function to handle user registration with security improvements
function register_user(mysqli $conn, string $rawUsername, string $rawEmail, string $rawPassword, string $rawPasswordConfirm): string {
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
    $stmtEmail = null;
    try{
        $stmtEmail = mysqli_prepare($conn, 'SELECT id FROM users WHERE email = ? LIMIT 1');
        mysqli_stmt_bind_param($stmtEmail, 's', $email);
        mysqli_stmt_execute($stmtEmail);
        mysqli_stmt_store_result($stmtEmail);
        if (mysqli_stmt_num_rows($stmtEmail) > 0) {
            security_log('warning', 'Registration attempt with existing email.', [
                'email_attempt' => $email,
            ]);
            send_email($email, 'Alert', null, null);
            return 'A confirmation email has been sent to your email address.';
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during existent email check for registration.', [
                        'email_attempt' => $email,
                    ]);
        return 'Something went wrong.';
    } finally {
        if ($stmtEmail) {
            mysqli_stmt_close($stmtEmail);
        }
    }

    // Verify username uniqueness
    $stmtUser = null;
    try {
        $stmtUser = mysqli_prepare($conn, 'SELECT id FROM users WHERE username = ? LIMIT 1');
        mysqli_stmt_bind_param($stmtUser, 's', $username);
        mysqli_stmt_execute($stmtUser);
        mysqli_stmt_store_result($stmtUser);
        if (mysqli_stmt_num_rows($stmtUser) > 0) {
            security_log('warning', 'Registration attempt with existing username.', [
                'username_attempt' => $username,
                'email_used' => $email,
            ]);
            return 'Username already exists.';
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during existent username check for registration.', [
                        'username_attempt' => $username,
                        'email_used' => $email,
                    ]);
        return 'Something went wrong.';
    } finally {
        if ($stmtUser) {
            mysqli_stmt_close($stmtUser);
        }
    }

    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'INSERT INTO users (username, email, password, is_premium, is_admin, is_verified) VALUES (?, ?, ?, 0, 0, 0)');
        mysqli_stmt_bind_param($stmt, 'sss', $username, $email, $hashedPassword);
        mysqli_stmt_execute($stmt);
        $user_id = mysqli_insert_id($conn);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during insert registered user into DB.', [
                        'user' => $username,
                        'email' => $email,
                    ]);
        return 'Something went wrong.';
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    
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

    $token = create_verification_token($user_id);
    if (!$token) {
        security_log('error', 'Could not create or insert the verification token, possibly for an already existing one.', [
            'user_id' => $user_id,
            'user' => $username,
            'email' => $email,
        ]);
        return 'Something went wrong.';
    }
    if (!send_email($email, 'VerifyReg', $token, 'verify_registration')) {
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
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $rawUsername = filter_input(INPUT_POST, 'username', FILTER_UNSAFE_RAW) ?? '';
    $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';
    $rawPasswordConfirm = filter_input(INPUT_POST, 'password_confirm') ?? '';

    $message = register_user($conn, $rawUsername, $rawEmail, $rawPassword, $rawPasswordConfirm);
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
            <p class="error flash"><?php echo $message; ?></p>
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
