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
            <a href="profile.php" style="display: flex; align-items: center; gap: 8px;">
                <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                    <circle cx="12" cy="7" r="4"></circle>
                </svg>
                <?php echo htmlspecialchars($user['username']); ?>
            </a>
            <a href="logout.php">Logout</a>
        <?php else: ?>
            <a href="login.php">Login</a>
            <a href="register.php">Register</a>
        <?php endif; ?>
    </nav>
</header>
