document.addEventListener('DOMContentLoaded', function() {
    const toggleBtn = document.getElementById('toggle-password-btn');
    const passwordFields = document.getElementById('password-fields');
    const labelSpan = document.getElementById('toggle-label');

    toggleBtn.addEventListener('click', function () {
        toggleBtn.classList.toggle('active');
        const isActive = toggleBtn.classList.contains('active');

        passwordFields.classList.toggle('is-visible', isActive);
        labelSpan.textContent = isActive ? 'Cancel Password Change' : 'Change Password';
        
        if (!isActive) {
            document.getElementById('old_password').value = '';
            document.getElementById('password').value = '';
            document.getElementById('confirm_password').value = '';
        }
    });
});