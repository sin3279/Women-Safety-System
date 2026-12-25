// Emergency SOS: 5 second cancellable countdown, then real GPS + server call.
(function () {
  const btn = document.getElementById('sosButton');
  if (!btn) return;
  const box = document.getElementById('sosResult');
  const cd = document.getElementById('countdownBox');
  const cdNum = document.getElementById('countdownNum');
  const cancelBtn = document.getElementById('cancelSos');
  const msgInput = document.getElementById('message');
  const shareInput = document.getElementById('share_live');
  const triggerUrl = btn.getAttribute('data-url');
  let timer = null;

  function stopCountdown() {
    clearInterval(timer); timer = null;
    cd.classList.add('d-none');
    btn.disabled = false;
  }

  btn.addEventListener('click', function () {
    let n = 5;
    btn.disabled = true;
    cd.classList.remove('d-none');
    cdNum.textContent = n;
    timer = setInterval(function () {
      n--;
      cdNum.textContent = n;
      if (n <= 0) { stopCountdown(); sendSos(); }
    }, 1000);
  });

  cancelBtn.addEventListener('click', function () {
    stopCountdown();
    WSS.box(box, 'secondary', 'SOS cancelled. Nothing was sent.');
  });

  async function sendSos() {
    btn.disabled = true;
    WSS.box(box, 'info', '<span class="spinner-border spinner-border-sm"></span> Getting your location and notifying your contacts...');
    const payload = { message: msgInput ? msgInput.value : '', share_live: shareInput ? shareInput.checked : false };
    let locNote = '';
    try {
      const pos = await WSS.getPosition({ timeout: 8000 });
      payload.lat = pos.coords.latitude;
      payload.lon = pos.coords.longitude;
      payload.accuracy = pos.coords.accuracy;
    } catch (err) {
      // The SOS is still recorded, clearly marked as having no location.
      locNote = '<br><strong>Location not included:</strong> ' + WSS.esc(err.message);
    }
    try {
      const r = await WSS.postJSON(triggerUrl, payload);
      if (!r.ok) { throw new Error(r.error || 'The SOS failed.'); }
      WSS.box(box, r.delivered > 0 ? 'success' : 'warning', WSS.esc(r.summary) + locNote);
      setTimeout(function () { window.location.href = r.redirect; }, 4000);
    } catch (err) {
      WSS.box(box, 'danger', 'The SOS could not be recorded: ' + WSS.esc(err.message) + ' <strong>Call 112 now.</strong>' + locNote);
      btn.disabled = false;
    }
  }
})();
