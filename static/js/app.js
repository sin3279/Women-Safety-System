// Shared helpers: CSRF-protected JSON posts, geolocation with readable errors, confirm dialogs.
(function () {
  const csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  window.WSS = {
    esc: esc,
    postJSON: async function (url, payload) {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf, 'X-Requested-With': 'fetch' },
        credentials: 'same-origin',
        body: JSON.stringify(payload || {})
      });
      let data = null;
      try { data = await res.json(); } catch (e) { /* not JSON */ }
      if (!data) { throw new Error('Unexpected server response (HTTP ' + res.status + ').'); }
      data._status = res.status;
      return data;
    },
    getPosition: function (opts) {
      return new Promise(function (resolve, reject) {
        if (!('geolocation' in navigator)) {
          return reject(Object.assign(new Error('This browser does not support location access.'), { code: 0 }));
        }
        navigator.geolocation.getCurrentPosition(resolve, function (err) {
          reject(Object.assign(new Error(WSS.geoMessage(err)), { code: err.code }));
        }, Object.assign({ enableHighAccuracy: true, timeout: 12000, maximumAge: 0 }, opts || {}));
      });
    },
    geoMessage: function (err) {
      const msgs = {
        1: 'Location permission was denied. Allow location access for this site in your browser settings.',
        2: 'Your location could not be determined (no GPS or network signal).',
        3: 'Getting your location timed out.'
      };
      return msgs[err.code] || 'Location error.';
    },
    box: function (el, type, html) {
      if (!el) return;
      el.className = 'alert alert-' + type;
      el.innerHTML = html;
    },
    // Leaflet map centred on India until a position is known.
    makeMap: function (id) {
      const el = document.getElementById(id);
      if (!el) return null;
      if (typeof L === 'undefined') {
        el.innerHTML = '<div class="p-4 text-center text-muted">The map library could not load. Check your internet connection.</div>';
        return null;
      }
      const map = L.map(id).setView([20.5937, 78.9629], 5);
      L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
        maxZoom: 19, attribution: '&copy; OpenStreetMap contributors'
      }).addTo(map);
      return map;
    }
  };

  // <form data-confirm="Are you sure?"> asks before submitting (CSP forbids inline handlers).
  document.addEventListener('submit', function (e) {
    const msg = e.target.getAttribute && e.target.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) { e.preventDefault(); }
  });

  // Select a read-only link's text on focus (CSP forbids inline handlers).
  document.addEventListener('focusin', function (e) {
    if (e.target.hasAttribute && e.target.hasAttribute('data-select-on-focus')) { e.target.select(); }
  });

  // Static maps: <div id="detailMap" class="map-box" data-lat=".." data-lon=".." data-points='[[lat,lon],...]'>
  document.addEventListener('DOMContentLoaded', function () {
    const el = document.getElementById('detailMap');
    if (!el) return;
    const map = WSS.makeMap('detailMap');
    if (!map) return;
    let points = [];
    try { points = JSON.parse(el.getAttribute('data-points') || '[]'); } catch (e) { points = []; }
    const lat = parseFloat(el.getAttribute('data-lat')), lon = parseFloat(el.getAttribute('data-lon'));
    if (!isNaN(lat) && !isNaN(lon)) { points.unshift([lat, lon]); }
    if (!points.length) return;
    points.forEach(function (p, i) { L.circleMarker(p, { radius: i === 0 ? 9 : 5, color: '#D6204F', fillOpacity: .8 }).addTo(map); });
    if (points.length > 1) { L.polyline(points, { color: '#6B34A8', weight: 3 }).addTo(map); }
    map.fitBounds(L.latLngBounds(points), { maxZoom: 16, padding: [30, 30] });
  });
})();
