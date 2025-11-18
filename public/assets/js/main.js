document.addEventListener('DOMContentLoaded', function () {
    var current = window.location.pathname.split('/').pop();
    var navLinks = document.querySelectorAll('nav.main-nav a');
    navLinks.forEach(function (link) {
        if (current && link.getAttribute('href') === current) {
            link.classList.add('active');
        }
    });

    setTimeout(function () {
        document.querySelectorAll('.flash').forEach(function (el) {
            el.style.display = 'none';
        });
    }, 4000);
});
