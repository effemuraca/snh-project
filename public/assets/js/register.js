(function () {
    var form = document.getElementById('registerForm');
    if (!form) { return; }
    var password = document.getElementById('registerPassword');
    var confirm = document.getElementById('registerPasswordConfirm');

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