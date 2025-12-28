<?php
require __DIR__ . '/../app/bootstrap.php';

$pageTitle = 'Error';
$bodyClass = 'error-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>

<main class="error-center">
    <div class="auth-card">
        <h1>An error occurred</h1>
        <p>Something went wrong. Please try again later.</p>
        <div class="auth-links">
            <a href="dashboard.php">Go to dashboard</a>
            <a href="login.php">Back to login</a>
        </div>
    </div>
</main>

<?php include __DIR__ . '/../partials/footer.php'; ?>
