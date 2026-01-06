<?php $user = current_user(); ?>
<header class="site-header">
    <div class="brand">
        <a href="dashboard.php">Music Hub</a>
    </div>
    <nav class="main-nav">
        <?php if ($user): ?>
            <a href="dashboard.php">Dashboard</a>
            <a href="upload_lyric.php">Upload Lyrics</a>
            <a href="upload_audio.php">Upload Audio</a>
            <a href="catalog.php">Catalog</a>
            <?php if ((int)$user['is_admin'] === 1): ?>
                <a href="admin_users.php">Admin Panel</a>
            <?php endif; ?>
            <a href="profile.php" class="nav-link-icon">
                <img src="assets/images/user.svg" alt="User profile" width="18" height="18">
                <?php echo htmlspecialchars($user['username']); ?>
            </a>
            <a href="logout.php">Logout</a>
        <?php else: ?>
            <a href="login.php">Login</a>
            <a href="register.php">Register</a>
        <?php endif; ?>
    </nav>
</header>
