<?php
require __DIR__ . '/../app/bootstrap.php';
require_login();
require_admin();
require_activity();
update_last_activity();

function load_users(): array
{
    try {
        return db_get_all_users();
    } catch (Exception $e) {
        security_log('error', 'Failed to load admin user list.', [
            'error' => $e->getMessage(),
        ]);
        return [];
    }
}

function evaluate_request()
{
    $user = current_user();
    // FIX: added sanitization and prepared statements to prevent SQL injection
    $userId = filter_input(INPUT_POST, 'user_id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    
    if (!$userId) {
        security_log('warning', 'Admin action blocked due to invalid user id.', [
            'admin_id' => $user['id'],
        ]);
        redirect_to('admin_users.php');
        return;
    }

    try {
        $changes = [];
        if (isset($_POST['toggle_premium'])) {
            if (db_toggle_user_premium($userId)) {
                $changes[] = 'premium';
            } else {
                throw new Exception('Failed to toggle premium');
            }
        }
        if (isset($_POST['toggle_admin'])) {
            if (db_toggle_user_admin($userId)) {
                $changes[] = 'admin';
            } else {
                throw new Exception('Failed to toggle admin');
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
    } catch (Exception $e) {
        security_log('error', 'Admin action failed.', [
            'admin_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
    redirect_to('admin_users.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Admin action blocked due to invalid CSRF token.', [
            'admin_id' => current_user()['id'],
        ]);
        redirect_to('admin_users.php');
    }
    try {
        evaluate_request();
    } catch (Exception $e) {
        security_log('error', 'Unhandled admin action error.', [
            'error' => $e->getMessage(),
        ]);
        redirect_to('admin_users.php');
    }
}

$users = load_users();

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
                            <td><?php echo htmlspecialchars($row['username'] ?? '', ENT_QUOTES, 'UTF-8'); ?></td>
                            <td><?php echo htmlspecialchars($row['email'] ?? '', ENT_QUOTES, 'UTF-8'); ?></td>
                            <td><?php echo !empty($row['is_premium']) ? 'Yes' : 'No'; ?></td>
                            <td><?php echo !empty($row['is_admin']) ? 'Yes' : 'No'; ?></td>
                            <td class="table-actions">
                                <form method="POST">
                                    <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
                                    <input type="hidden" name="user_id" value="<?php echo (int)($row['id'] ?? 0); ?>">
                                    <button type="submit" name="toggle_premium">Toggle Premium</button>
                                </form>
                                <form method="POST">
                                    <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
                                    <input type="hidden" name="user_id" value="<?php echo (int)($row['id'] ?? 0); ?>">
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
