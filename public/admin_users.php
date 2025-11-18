<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
require_admin();
$user = current_user();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $userId = (int) $_POST['user_id'];
    if (isset($_POST['toggle_premium'])) {
        mysqli_query($conn, "UPDATE users SET is_premium = 1 - is_premium WHERE id = " . $userId);
    }
    if (isset($_POST['toggle_admin'])) {
        mysqli_query($conn, "UPDATE users SET is_admin = 1 - is_admin WHERE id = " . $userId);
    }
    refresh_session_user($conn, $user['id']);
    redirect_to('admin_users.php');
}
$usersResult = mysqli_query($conn, "SELECT * FROM users ORDER BY created_at DESC");
$users = [];
if ($usersResult) {
    while ($row = mysqli_fetch_assoc($usersResult)) {
        $users[] = $row;
    }
}
$pageTitle = 'Admin Panel';
include __DIR__ . '/../partials/head.php';
include __DIR__ . '/../partials/nav.php';
?>
<main class="layout">
    <section class="panel">
        <h1>Manage Users</h1>
        <div class="table-wrapper">
            <table>
                <thead>
                    <tr>
                        <th>Username</th>
                        <th>Email</th>
                        <th>Premium</th>
                        <th>Admin</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($users as $row): ?>
                        <tr>
                            <td><?php echo $row['username']; ?></td>
                            <td><?php echo $row['email']; ?></td>
                            <td><?php echo $row['is_premium'] ? 'Yes' : 'No'; ?></td>
                            <td><?php echo $row['is_admin'] ? 'Yes' : 'No'; ?></td>
                            <td class="table-actions">
                                <form method="POST">
                                    <input type="hidden" name="user_id" value="<?php echo $row['id']; ?>">
                                    <button type="submit" name="toggle_premium">Toggle Premium</button>
                                </form>
                                <form method="POST">
                                    <input type="hidden" name="user_id" value="<?php echo $row['id']; ?>">
                                    <button type="submit" name="toggle_admin">Toggle Admin</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>
<?php include __DIR__ . '/../partials/footer.php'; ?>
