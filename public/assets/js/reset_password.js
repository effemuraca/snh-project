(function () {
    var form = document.getElementById('resetPasswordForm');
    if (!form) { return; }
    var password = document.getElementById('resetPassword');
    var confirm = document.getElementById('resetPasswordConfirm');

    function validateMatch() {
        if (confirm.value && password.value !== confirm.value) {
            confirm.setCustomValidity('Passwords must match.');
        } else {
            confirm.setCustomValidity('');
        }
    }

    password.addEventListener('input', validateMatch);
    confirm.addEventListener('input', validateMatch);
    form.addEventListener('submit', validateMatch);
})();