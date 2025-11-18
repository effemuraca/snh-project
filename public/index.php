<?php
require __DIR__ . '/../app/bootstrap.php';
if (is_logged_in()) {
    redirect_to('dashboard.php');
}
$pageTitle = 'Music Hub';
$bodyClass = 'landing-body';
$hideNav = true;
include __DIR__ . '/../partials/head.php';
?>
<main class="landing">
    <h1>Music Hub</h1>
    <p>Share lyrics, demo tracks, and connect with fellow artists.</p>
    <div class="actions">
        <a class="button" href="login.php">Login</a>
        <a class="button ghost" href="register.php">Register</a>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
