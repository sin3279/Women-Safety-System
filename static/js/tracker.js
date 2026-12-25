// Sends GPS updates to the server, but ONLY while the user has an active, consented share.
// Browsers cannot track in the background, so updates stop when the page is closed.
(function () {
  const urlMeta = document.querySelector('meta[name="location-update-url"]');
  if (!urlMeta || !window.WSS) return;
  const INTERVAL_MS = 15000;
  let watchId = null, lastSent = 0;

  window.WSS.tracker = {
    get active() { return watchId !== null; },
    start: function (cb) {
      cb = cb || {};
      if (watchId !== null) return true;
      if (!('geolocation' in navigator)) { if (cb.onError) cb.onError('This browser does not support location access.', 0); return false; }
      watchId = navigator.geolocation.watchPosition(function (pos) {
        if (cb.onPoint) cb.onPoint(pos);
        const now = Date.now();
        if (now - lastSent < INTERVAL_MS) return;
        lastSent = now;
        WSS.postJSON(urlMeta.content, {
          lat: pos.coords.latitude, lon: pos.coords.longitude, accuracy: pos.coords.accuracy
        }).then(function (r) {
          if (r.ok) { if (cb.onSaved) cb.onSaved(); return; }
          if (r._status === 403) { window.WSS.tracker.stop(); }
          if (cb.onError) cb.onError(r.error || 'Could not save location.', r._status);
        }).catch(function (e) { if (cb.onError) cb.onError(e.message, 0); });
      }, function (err) {
        if (cb.onError) cb.onError(WSS.geoMessage(err), err.code);
        if (err.code === 1) { window.WSS.tracker.stop(); }
      }, { enableHighAccuracy: true, maximumAge: 5000, timeout: 20000 });
      return true;
    },
    stop: function () {
      if (watchId !== null) { navigator.geolocation.clearWatch(watchId); watchId = null; }
    }
  };

  // Pages that render <div id="autoTrack"> have a live share: keep sending updates while open.
  document.addEventListener('DOMContentLoaded', function () {
    const auto = document.getElementById('autoTrack');
    if (!auto) return;
    const note = document.getElementById('trackNote');
    WSS.tracker.start({
      onSaved: function () { if (note) note.textContent = 'Live location sent at ' + new Date().toLocaleTimeString() + '. Keep this page open.'; },
      onError: function (msg) { if (note) { note.className = 'small text-danger'; note.textContent = 'Live location problem: ' + msg; } }
    });
  });
})();
