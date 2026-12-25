// Public page for trusted contacts: polls the latest saved position for a valid share token.
(function () {
  const app = document.getElementById('trackApp');
  if (!app || !window.WSS) return;
  const msg = document.getElementById('trackMsg');
  const meta = document.getElementById('trackMeta');
  const who = document.getElementById('trackWho');
  const sosBox = document.getElementById('trackSos');
  const mapsLink = document.getElementById('trackMapsLink');
  const map = WSS.makeMap('map');
  let marker = null, first = true, timer = null;

  async function poll() {
    try {
      const res = await fetch(app.getAttribute('data-url'), { cache: 'no-store' });
      const d = await res.json();
      if (!d.ok) { WSS.box(msg, 'danger', WSS.esc(d.error)); clearInterval(timer); return; }
      who.textContent = d.name + ' - live location';
      if (d.sos_status) {
        sosBox.classList.remove('d-none');
        sosBox.innerHTML = '<strong>SOS status: ' + WSS.esc(d.sos_status) + '</strong><br>' + WSS.esc(d.sos_message || '');
      }
      if (!d.has_location) { WSS.box(msg, 'warning', 'No location has been received yet.'); return; }
      WSS.box(msg, 'success py-2', 'Last update: ' + WSS.esc(d.updated) + ' IST');
      meta.textContent = 'Coordinates: ' + d.lat.toFixed(6) + ', ' + d.lon.toFixed(6) +
        (d.accuracy ? ' (accuracy about ' + Math.round(d.accuracy) + ' m)' : '') + ' | Link valid until ' + d.expires + ' IST';
      mapsLink.href = d.maps_url;
      mapsLink.classList.remove('d-none');
      if (map) {
        if (!marker) { marker = L.marker([d.lat, d.lon]).addTo(map); } else { marker.setLatLng([d.lat, d.lon]); }
        if (first) { map.setView([d.lat, d.lon], 16); first = false; } else { map.panTo([d.lat, d.lon]); }
      }
    } catch (e) { WSS.box(msg, 'warning', 'Connection problem. Retrying...'); }
  }
  poll();
  timer = setInterval(poll, 10000);
})();
