<?php
require __DIR__ . '/../app/bootstrap.php';

define('MAX_FAILED_ATTEMPTS_LOGIN', 3);
define('FAILED_ATTEMPTS_WINDOW', 10);
define('LOCK_ACCOUNT_DURATION', 30*60);

$error = '';
$authenticated = false;
$email= null;

// FIX: gestione errori e logica
function authenticate(mysqli $conn, string $rawEmail, string $rawPassword): array|string {

    $email = filter_var(trim($rawEmail), FILTER_VALIDATE_EMAIL);
    $password = trim($rawPassword);

    if (!$email || $password === '') {
        return 'All fields are required.';
    }

    $stmt = null;
    try {
        $stmt = mysqli_prepare($conn, 'SELECT * FROM users WHERE email = ? AND is_verified = 1 LIMIT 1');
        mysqli_stmt_bind_param($stmt, 's', $email);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($result && mysqli_num_rows($result) === 1) {
            return 'Invalid credentials or too many failed attempts.';
        }
        $user = mysqli_fetch_assoc($result);
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'User not found during login.', [
                        'user' => $username,
                        'email' => $email,
                    ]);
        return 'Invalid credentials or too many failed attempts.';
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    // FIX: check locked account and failed login logic
    if (!empty($user['locked_until']) && strtotime($user['locked_until']) > time()) {
        return 'Invalid credentials or too many failed attempts.';
    }

    try {
        if (
            empty($user['password']) ||
            !verify_password_secure($password, $user['password'])
        ) {
            $stmt = null;
            $stmt = mysqli_prepare($conn, "SELECT COUNT(*) AS failed_attempts 
                                           FROM failed_login 
                                           WHERE user_id = ? AND 
                                                 occurred_at > DATE_SUB(NOW(), INTERVAL ".FAILED_ATTEMPTS_WINDOW." MINUTE)"
                                   );
            mysqli_stmt_bind_param($stmt, 'i', $user['id']);
            mysqli_stmt_execute($stmt);
            mysqli_stmt_bind_result($stmt, $failed_attempts);
            mysqli_stmt_fetch($stmt);

            if ($failed_attempts + 1 >= MAX_FAILED_ATTEMPTS_LOGIN) {
                mysqli_stmt_close($stmt);
                $stmt = null;
                $stmt = mysqli_prepare($conn, "UPDATE users 
                                               SET locked_until = ? 
                                               WHERE id = ?"
                                      );
                $user['locked_until'] = date("Y-m-d H:i:s", time() + LOCK_ACCOUNT_DURATION);
                mysqli_stmt_bind_param($stmt, 'si', $user['locked_until'], $user['id']);
                mysqli_stmt_execute($stmt);
                if (mysqli_stmt_affected_rows($stmt) === 0) {
                    security_log('error', 'Could not update user lock status during failed login.', [
                        'user_id' => $user_id,
                    ]);
                    return 'Invalid Credentials or too many failed attempts.';
                }
            }
            mysqli_stmt_close($stmt);
            $stmt = null;
            $stmt = mysqli_prepare($conn, 'INSERT INTO failed_login (user_id)
                                           VALUES (?)');
            mysqli_stmt_bind_param($stmt, 'i', $user['id']);
            mysqli_stmt_execute($stmt);
            return 'Invalid Credentials or too many failed attempts.';
        }
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Password verification failed.', ['user' => $email]);
        return 'Invalid credentials or too many failed attempts.';
    }
    // return $user['id'];
    return $user;
}

// FIX: added sanitization and prepared statements to prevent SQL injection
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawEmail = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL) ?? '';
    $rawPassword = filter_input(INPUT_POST, 'password') ?? '';

    $result = authenticate($conn, $rawEmail, $rawPassword);

    if (is_string($result)) {
        $error = $result;
    } else {
        // FIX: added session_regenerate_id to prevent session fixation attacks
        session_regenerate_id(true);
        $_SESSION['user'] = $result;
        security_log('info', 'User logged in.', ['user' => $result['email']]);
        // $authenticated = true; inutile
        redirect_to('dashboard.php');
    }

    if (!$authenticated) {
        $attemptedUser = $email ?? trim((string)$rawEmail) ?: 'missing';
        security_log('warning', 'Failed login attempt.', ['user_attempt' => $attemptedUser]);
        if (!$error) {
            $error = 'Login failed. Please try again.';
        }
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
            <p class="error flash"><?php echo $error; ?></p>
        <?php endif; ?>
        <form method="POST" class="auth-form">
            <label>Email</label>
            <input type="email" name="email" required>
            <label>Password</label>
            <input type="password" name="password" required>
            <button type="submit">Login</button>
        </form>
        <div class="auth-links">
            <a href="register.php">Create account</a>
            <a href="forgot_password.php">Forgot password?</a>
        </div>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
