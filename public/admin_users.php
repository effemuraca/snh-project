<?php
require_once __DIR__ . '/../app/bootstrap.php';
require_once __DIR__ . '/../app/db_functions.php';

$user = require_admin();

// Process admin form actions.
function evaluate_request()
{
    global $user;
    $userId = sanitize_int_id($_POST['user_id'] ?? null);
    
    if (!$userId) {
        security_log('warning', 'Admin action blocked due to invalid user id.', [
            'admin_id' => $user['id'],
        ]);
        return;
    }

    try {
        $changes = [];
        if (isset($_POST['toggle_premium'])) {
            if (db_toggle_user_premium($userId)) {
                $changes[] = 'premium';
            } else {
                throw new InternalException('error', 'Failed to toggle premium', [
                    'admin_id' => $user['id'],
                    'target_user_id' => $userId,
                ]);
            }
        }
        if (isset($_POST['toggle_admin'])) {
            if (db_toggle_user_admin($userId)) {
                $changes[] = 'admin';
            } else {
                throw new InternalException('error', 'Failed to toggle admin', [
                    'admin_id' => $user['id'],
                    'target_user_id' => $userId,
                ]);
            }
        }
        if ($changes) {
            security_log('info', 'Admin updated user flags.', [
                'admin_id' => $user['id'],
                'target_user_id' => $userId,
                'changes' => implode(',', $changes),
            ]);
        } else {
            security_log('notice', 'Admin panel POST request without changes.', [
                'admin_id' => $user['id'],
                'target_user_id' => $userId,
            ]);
        }
    } catch (InternalException $e) {
        security_log($e->getLogType(), $e->getLogMessage(), $e->getLogContext());
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error during admin action.', [
            'admin_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    } catch (Exception $e) {
        security_log('error', 'Unexpected error during admin action.', [
            'admin_id' => $user['id'],
            'error' => $e->getMessage(),
        ]);
    }
}

// Enforce POST method and CSRF token.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!check_anti_csrf_token()) {
        security_log('warning', 'Admin action blocked due to invalid CSRF token.', [
            'admin_id' => $user['id'],
        ]);
    } else {
        evaluate_request();
    }
    redirect_to('admin_users.php');
}

// Get users list.
function load_users(): array
{
    try {
        return db_get_all_users();
    } catch (mysqli_sql_exception $e) {
        security_log('error', 'Database error loading admin user list.', [
            'error' => $e->getMessage(),
        ]);
        return [];
    } catch (Exception $e) {
        security_log('error', 'Unexpected error loading admin user list.', [
            'error' => $e->getMessage(),
        ]);
        return [];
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
                            <td><?php echo !empty($row['is_admin']) ? '-' : (!empty($row['is_premium']) ? 'Yes' : 'No'); ?></td>
                            <td><?php echo !empty($row['is_admin']) ? 'Yes' : 'No'; ?></td>
                            <td class="table-actions">
                                <form method="POST">
                                    <input type="hidden" name="anti_csrf_token" value="<?php echo htmlspecialchars($_SESSION['anti_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
                                    <input type="hidden" name="user_id" value="<?php echo (int)($row['id'] ?? 0); ?>">
                                    <button type="submit" name="toggle_premium" <?php echo !empty($row['is_admin']) ? 'disabled' : ''; ?>>Toggle Premium</button>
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
