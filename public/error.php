<?php
require __DIR__ . '/../app/bootstrap.php';

$pageTitle = 'Error';
$bodyClass = 'error-body';
$hideNav = true;

include __DIR__ . '/../partials/head.php';
?>
<main class="auth-shell">
    <div class="auth-card">
        <h1>Si è verificato un errore</h1>
        <p>Qualcosa è andato storto. Riprova più tardi.</p>
        <div class="auth-links">
            <a href="dashboard.php">Vai alla dashboard</a>
            <a href="login.php">Torna al login</a>
        </div>
    </div>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
