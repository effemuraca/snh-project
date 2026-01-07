<?php
if (empty($message) || !is_array($message)) {
    return;
}

$type = $message['type'] ?? 'info';
$text = $message['text'] ?? '';

if (!is_string($type) || $type === '') {
    $type = 'info';
}
if (!is_string($text) || $text === '') {
    return;
}

$type = strtolower($type);
if (!in_array($type, ['error', 'success', 'info'], true)) {
    $type = 'info';
}

$class = 'notice notice-' . $type;
?>

<div class="<?php echo htmlspecialchars($class, ENT_QUOTES, 'UTF-8'); ?>">
    <?php echo htmlspecialchars($text, ENT_QUOTES, 'UTF-8'); ?>
</div>
