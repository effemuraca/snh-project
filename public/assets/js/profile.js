document.addEventListener('DOMContentLoaded', function() {
    const toggleBtn = document.getElementById('toggle-password-btn');
    const passwordFields = document.getElementById('password-fields');
    
    if (toggleBtn && passwordFields) {
        toggleBtn.addEventListener('click', function() {
            const isHidden = passwordFields.style.display === 'none';
            passwordFields.style.display = isHidden ? 'block' : 'none';
            
            // Update button state
            if (isHidden) {
                toggleBtn.style.background = 'var(--accent)';
                toggleBtn.style.color = '#000';
                toggleBtn.innerHTML = `
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
                    Cancel Password Change
                `;
            } else {
                toggleBtn.style.background = 'transparent';
                toggleBtn.style.color = 'var(--accent)';
                toggleBtn.innerHTML = `
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                    Change Password
                `;
                
                // Clear fields when hiding
                document.getElementById('old_password').value = '';
                document.getElementById('password').value = '';
                document.getElementById('confirm_password').value = '';
            }
        });
    }
});