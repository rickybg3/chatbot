// CinemaElite Florida — Site Interactions

// Mobile nav toggle
const hamburger = document.getElementById('hamburger');
const mobileMenu = document.getElementById('mobileMenu');

hamburger.addEventListener('click', () => {
  mobileMenu.classList.toggle('open');
});

// Close mobile menu on link click
mobileMenu.querySelectorAll('a').forEach(link => {
  link.addEventListener('click', () => mobileMenu.classList.remove('open'));
});

// Sticky nav background on scroll
const navHeader = document.querySelector('.nav-header');
window.addEventListener('scroll', () => {
  navHeader.style.background = window.scrollY > 40
    ? 'rgba(10,10,15,0.98)'
    : 'rgba(10,10,15,0.92)';
});

// Smooth reveal on scroll (Intersection Observer)
const revealEls = document.querySelectorAll(
  '.package-card, .testimonial-card, .step, .trust-item, .city-tag'
);

const revealObserver = new IntersectionObserver((entries) => {
  entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.style.opacity = '1';
      entry.target.style.transform = 'translateY(0)';
      revealObserver.unobserve(entry.target);
    }
  });
}, { threshold: 0.1, rootMargin: '0px 0px -40px 0px' });

revealEls.forEach(el => {
  el.style.opacity = '0';
  el.style.transform = 'translateY(20px)';
  el.style.transition = 'opacity 0.5s ease, transform 0.5s ease';
  revealObserver.observe(el);
});

// Contact form — simulated submission
const form = document.getElementById('contactForm');
const successMsg = document.getElementById('formSuccess');

form.addEventListener('submit', (e) => {
  e.preventDefault();

  const firstName = form.firstName.value.trim();
  const email = form.email.value.trim();

  if (!firstName || !email) {
    alert('Please fill in your name and email to continue.');
    return;
  }

  const submitBtn = form.querySelector('button[type="submit"]');
  submitBtn.textContent = 'Sending...';
  submitBtn.disabled = true;

  // Simulate async submission
  setTimeout(() => {
    submitBtn.style.display = 'none';
    successMsg.style.display = 'block';
    form.reset();
  }, 1200);
});
