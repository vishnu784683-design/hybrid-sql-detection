document.addEventListener('DOMContentLoaded', () => {
  fetch('/api/security-events')
    .then((response) => response.json())
    .then((data) => {
      console.log('Security data loaded', data.length);
    })
    .catch((error) => console.error('Security API failed', error));
});