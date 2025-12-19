<?php
require __DIR__ . '/../app/bootstrap.php';
$message = '';

function verify_registration(mysqli $conn, string $token): string {
    if (!$token) {
        return 'Something went wrong or verification window expired.';
    }

    $stmt = mysqli_prepare($conn,
        "SELECT user_id FROM token_verification 
        WHERE token = ? AND expires_at > NOW()"
    );

    mysqli_stmt_bind_param($stmt, 's', $token);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);

    if ($row = mysqli_fetch_assoc($result)) {
        $user_id = $row['user_id'];
    } else {
        return 'Something went wrong or verification window expired.';
    }

    $stmt = mysqli_prepare($conn, 'UPDATE users 
                                   SET is_verified = 1
                                   WHERE user_id = ? AND created_at > NOW() - INTERVAL 10 MINUTE');
    if (!$stmt) {
        security_log('info', 'Error during updating verify attribute of a registered user into DB.', [
                'user_id' => $user_id,
            ]);
        return 'Something went wrong or verification window expired.';
    }
    mysqli_stmt_bind_param($stmt, 'i', $user_id);
    if (mysqli_stmt_execute($stmt)) {
        security_log('info', 'New user registration completed and verified.', [
            'user' => $user_id,
        ]);
        mysqli_stmt_close($stmt);
        return 'Account succeessfully registered.';
    }
    mysqli_stmt_close($stmt);
    return 'Something went wrong or verification window expired.';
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