document.addEventListener('DOMContentLoaded', () => {
  fetch('/api/dashboard')
    .then((response) => response.json())
    .then((data) => {
      console.log('Dashboard data loaded', data);
    })
    .catch((error) => console.error('Dashboard API failed', error));
});
