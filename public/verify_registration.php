<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';

// FIX: Verify registration
function verify_registration(mysqli $conn, string $token): string {
    if (!$token) {
        return 'Invalid or expired token.';
    }
    $user_id = null;
    try {
        $stmt = null;
        $stmt = mysqli_prepare($conn,
            "SELECT user_id FROM verification_token 
            WHERE token = ? AND expires_at > NOW()"
        );
        mysqli_stmt_bind_param($stmt, 's', $token);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);

        if ($row = mysqli_fetch_assoc($result)) {
            $user_id = $row['user_id'];
        } else {
            security_log('error', 'No verification token found in the DB.', [
                'user_id' => $user_id,
            ]);
            return 'Invalid or expired token.';
        }
        mysqli_stmt_close($stmt);
        $stmt = null;
        $stmt = mysqli_prepare($conn, 'UPDATE users 
                                       SET is_verified = 1
                                       WHERE user_id = ?');
        mysqli_stmt_bind_param($stmt, 'i', $user_id);
        mysqli_stmt_execute($stmt);
        if (mysqli_stmt_affected_rows($stmt) === 0) {
            security_log('error', 'Could not update user verified status on DB.', [
                'user_id' => $user_id,
            ]);
            return 'Invalid or expired token.';
        }
        security_log('info', 'New user registration completed and verified.', [
            'user' => $user_id,
        ]);

        if (!delete_verification_token($token)) {
            security_log('error', 'Failed to delete verification token used to verify registration.', [
                'user' => $user_id,
            ]);
        }
        return 'Account succeessfully registered.';
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Error during registration account on the DB.', [
                        'user_id' => $user_id,
                    ]);
        return 'Invalid or expired token.';
    } finally {
        if ($stmt) {
            mysqli_stmt_close($stmt);
        }
    }
    return 'Invalid or expired token.';
}


if ($_SERVER['REQUEST_METHOD'] === 'GET') {

    $token = $_GET['token'] ?? null;
    $message = verify_registration($conn, $token);
}

$pageTitle = 'Verify Registration';
$bodyClass = 'auth-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Registration status:</h1>
        <?php if ($message): ?>
            <p class="error flash"><?php echo $message; ?></p>
        <?php endif; ?>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>