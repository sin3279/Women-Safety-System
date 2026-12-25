// Incident form: optionally attach the current coordinates (only when the user taps the button).
(function () {
  const btn = document.getElementById('useLocation');
  if (!btn || !window.WSS) return;
  const note = document.getElementById('useLocationNote');
  btn.addEventListener('click', async function () {
    btn.disabled = true;
    note.className = 'form-text';
    note.textContent = 'Finding your location...';
    try {
      const pos = await WSS.getPosition();
      const lat = pos.coords.latitude.toFixed(7), lon = pos.coords.longitude.toFixed(7);
      document.getElementById('latitude').value = lat;
      document.getElementById('longitude').value = lon;
      const text = document.getElementById('location_text');
      if (!text.value.trim()) { text.value = 'Current location (' + lat + ', ' + lon + ')'; }
      note.textContent = 'Coordinates attached: ' + lat + ', ' + lon;
    } catch (err) {
      note.className = 'form-text text-danger';
      note.textContent = err.message + ' You can still type the place by hand.';
    }
    btn.disabled = false;
  });
})();
