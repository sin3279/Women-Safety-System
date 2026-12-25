// Location page: show the current position on a map and a Google Maps link. Nothing is saved from
// "Locate me"; saving only happens while a consented live share is active.
(function () {
  const app = document.getElementById('locationApp');
  if (!app || !window.WSS) return;
  const map = WSS.makeMap('map');
  const status = document.getElementById('trackStatus');
  const coordsEl = document.getElementById('coords');
  const linkEl = document.getElementById('mapsLink');
  const locateBtn = document.getElementById('locateOnce');
  let marker = null, circle = null, first = true;

  const lastLat = parseFloat(app.getAttribute('data-last-lat')), lastLon = parseFloat(app.getAttribute('data-last-lon'));
  if (map && !isNaN(lastLat) && !isNaN(lastLon)) {
    marker = L.marker([lastLat, lastLon]).addTo(map).bindPopup('Last saved location');
    map.setView([lastLat, lastLon], 15);
  }

  function show(pos) {
    const lat = pos.coords.latitude, lon = pos.coords.longitude, acc = pos.coords.accuracy;
    if (map) {
      if (!marker) { marker = L.marker([lat, lon]).addTo(map); } else { marker.setLatLng([lat, lon]); }
      marker.bindPopup('You are here (about ' + Math.round(acc) + ' m)');
      if (circle) { map.removeLayer(circle); }
      circle = L.circle([lat, lon], { radius: acc, color: '#D6204F', fillOpacity: 0.1 }).addTo(map);
      if (first) { map.setView([lat, lon], 16); first = false; } else { map.panTo([lat, lon]); }
    }
    coordsEl.textContent = lat.toFixed(6) + ', ' + lon.toFixed(6) + '  (accuracy about ' + Math.round(acc) + ' m)';
    linkEl.href = 'https://www.google.com/maps?q=' + lat.toFixed(7) + ',' + lon.toFixed(7);
    linkEl.classList.remove('d-none');
  }

  locateBtn.addEventListener('click', async function () {
    locateBtn.disabled = true;
    WSS.box(status, 'info', '<span class="spinner-border spinner-border-sm"></span> Finding your location...');
    try {
      const pos = await WSS.getPosition();
      show(pos);
      WSS.box(status, 'success', 'Location found. This reading is shown only on your screen and was not saved.');
    } catch (err) {
      WSS.box(status, 'danger', WSS.esc(err.message));
    }
    locateBtn.disabled = false;
  });

  // A consented live share is active: keep the map and the server updated while this page is open.
  if (app.getAttribute('data-live') === '1' && WSS.tracker) {
    WSS.box(status, 'info', 'Live sharing is ON. Your position is sent about every 15 seconds while this page stays open.');
    WSS.tracker.start({
      onPoint: show,
      onSaved: function () { WSS.box(status, 'success', 'Live location sent at ' + new Date().toLocaleTimeString() + '.'); },
      onError: function (msg) { WSS.box(status, 'danger', WSS.esc(msg)); }
    });
  }
})();
