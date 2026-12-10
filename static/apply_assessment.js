

    // Autosave: persist each answer as it's chosen, so a dropped connection (or a
    // dead battery, or a closed tab) doesn't cost the candidate their one sitting.
    // The page re-opens with these answers pre-filled and the clock still running.
    // Fire-and-forget: a failed autosave must never interrupt the exam.
    (function () {
      var form = document.querySelector('#exam-result form');
      if (!form) return;
      var pending = null;
      // Single flight: never start a save while one is pending. A request that
      // arrives meanwhile (change, heartbeat) only marks `dirty`; when the
      // in-flight save settles ONE follow-up goes out, built from the form as it is
      // then, so rapid changes coalesce to the latest answers.
      var inFlight = false;
      var dirty = false;
      function settle() {
        inFlight = false;
        if (dirty) { dirty = false; save(); }
      }
      function csrfToken() {
        var m = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/);
        if (!m) { m = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/); }
        return m ? m[1] : null;
      }
      function save() {
        if (inFlight) { dirty = true; return; }
        send();
      }
      function send() {
        inFlight = true;
        try {
          var body = new FormData(form);
          var token = csrfToken();
          var ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
          // A hung request must not wedge saving forever.
          var guard = setTimeout(function () { if (ctl) ctl.abort(); }, 15000);
          fetch('/apply/assessment/save', {
            method: 'POST',
            body: body,
            headers: token ? { 'x-csrf-token': token } : {},
            signal: ctl ? ctl.signal : undefined,
            keepalive: true          // still sent if the tab is closing
          }).catch(function () { /* offline — the next change retries */ })
            .then(function () { clearTimeout(guard); settle(); });
        } catch (e) { inFlight = false; /* never block the candidate */ }
      }
      form.addEventListener('change', function () {
        clearTimeout(pending);
        pending = setTimeout(save, 800);   // debounce rapid clicking
      });
      // Heartbeat while connected. The server derives elapsed time from its own
      // start timestamp; no browser-provided duration is trusted.
      // Skipped while a save is pending: it must not overlap a change-save.
      setInterval(function () { if (!inFlight) save(); }, 10000);
      // Close-time flush: ALWAYS send (keepalive), even with a save in flight, and
      // flush a pending debounced save; a queued follow-up would never run once the
      // tab is gone. Server-side overlap is harmless (one guarded UPDATE, no row lock).
      window.addEventListener('pagehide', function () {
        clearTimeout(pending);
        send();
      });
    })();

    // Countdown: server-seeded remaining seconds (survives a re-open). At zero,
    // auto-submit whatever's answered — noValidate so partial answers go through.
    (function () {
      var el = document.getElementById('exam-timer');
      if (!el) return;
      var remaining = parseInt(el.getAttribute('data-remaining'), 10) || 0;
      var display = document.getElementById('timer-display');
      var form = document.querySelector('#exam-result form');
      function render() {
        var m = Math.floor(remaining / 60), s = remaining % 60;
        display.textContent = m + ':' + (s < 10 ? '0' : '') + s;
      }
      render();
      var iv = setInterval(function () {
        remaining -= 1;
        if (remaining <= 0) {
          clearInterval(iv);
          display.textContent = '0:00';
          if (form) { form.noValidate = true; form.requestSubmit(); }
          return;
        }
        render();
      }, 1000);
    })();

