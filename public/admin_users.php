<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
require_admin();
$user = current_user();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $userId = filter_input(INPUT_POST, 'user_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($userId) {
        $changes = [];
        if (isset($_POST['toggle_premium'])) {
            $stmt = null;
            try {
                $stmt = mysqli_prepare($conn, 'UPDATE users SET is_premium = 1 - is_premium WHERE id = ?');
                mysqli_stmt_bind_param($stmt, 'i', $userId);
                mysqli_stmt_execute($stmt);
                $changes[] = 'premium';
            } catch (mysqli_sql_exception $e) {
                security_log('error', 'Error toggling premium status.', ['user_id' => $userId]);
            } finally {
                if ($stmt) {
                    mysqli_stmt_close($stmt);
                }
            }
        }
        if (isset($_POST['toggle_admin'])) {
            $stmt = null;
            try {
                $stmt = mysqli_prepare($conn, 'UPDATE users SET is_admin = 1 - is_admin WHERE id = ?');
                mysqli_stmt_bind_param($stmt, 'i', $userId);
                mysqli_stmt_execute($stmt);
                $changes[] = 'admin';
            } catch (mysqli_sql_exception $e) {
                security_log('error', 'Error toggling admin status.', ['user_id' => $userId]);
            } finally {
                if ($stmt) {
                    mysqli_stmt_close($stmt);
                }
            }
        }
        if ($changes) {
            security_log('info', 'Admin updated user flags.', [
                'admin_id' => $user['id'],
                'target_user_id' => $userId,
                'changes' => implode(',', $changes),
            ]);
        } else {
            security_log('notice', 'Admin panel POST without changes.', [
                'admin_id' => $user['id'],
                'target_user_id' => $userId,
            ]);
        }
        refresh_session_user($conn, $user['id']);
    } else {
        security_log('warning', 'Admin action blocked due to invalid user id.', [
            'admin_id' => $user['id'],
        ]);
    }
    redirect_to('admin_users.php');
}

$users = [];
$stmt = null;
try {
    $stmt = mysqli_prepare($conn, 'SELECT * FROM users ORDER BY created_at DESC');
    mysqli_stmt_execute($stmt);
    $usersResult = mysqli_stmt_get_result($stmt);
    while ($row = mysqli_fetch_assoc($usersResult)) {
        $users[] = $row;
    }
} catch (mysqli_sql_exception $e) {
    security_log('error', 'Error fetching users for admin panel.');
} finally {
    if ($stmt) {
        mysqli_stmt_close($stmt);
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
