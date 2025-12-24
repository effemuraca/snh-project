document.addEventListener('DOMContentLoaded', function() {
     const toggleBtn = document.getElementById('toggle-password-btn');
    const passwordFields = document.getElementById('password-fields');
    const lockIcon =  document.getElementById('#lock-icon');
    const cancelIcon =  document.getElementById('#cancel-icon');
    const labelSpan =  document.getElementById('#toggle-label');

    toggleBtn.addEventListener('click', function () {
        const isActive = passwordFields.style.display === 'none' || passwordFields.style.display === '';

        passwordFields.style.display = isActive ? 'block' : 'none';
        labelSpan.textContent = isActive ? 'Cancel Password Change' : 'Change Password';
        lockIcon.style.display = isActive ? 'none' : 'inline';
        cancelIcon.style.display = isActive ? 'inline' : 'none';
        toggleBtn.style.background = isActive ? 'var(--accent)' : 'transparent';
        toggleBtn.style.color = isActive ? '#000' : 'var(--accent)';
        if (!isActive) {
            document.getElementById('old_password').value = '';
            document.getElementById('password').value = '';
            document.getElementById('confirm_password').value = '';
        }
    });
});