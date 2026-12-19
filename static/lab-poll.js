(function () {
  // Lab status and operation pollers are htmx elements that re-arm themselves
  // from each successful reply. A refused or failed poll swaps nothing in, so
  // without this the page would stop updating until it is reloaded.
  var MIN_DELAY_MS = 2000;
  var MAX_DELAY_MS = 60000;
  var DEFAULT_DELAY_MS = 5000;
  var JITTER_MS = 1000;
  var RETRY_EVENT = 'lab-poll-retry';
  var timers = new Map();

  function isPoller(elt) {
    return !!(elt && elt.nodeType === 1 && elt.hasAttribute && elt.hasAttribute('data-lab-poll'));
  }

  function baseDelay(xhr) {
    var header = xhr && xhr.getResponseHeader ? xhr.getResponseHeader('Retry-After') : null;
    if (header !== null && header !== undefined && /^\s*\d+\s*$/.test(String(header))) {
      return parseInt(header, 10) * 1000;
    }
    return DEFAULT_DELAY_MS;
  }

  function retryDelay(xhr) {
    var delay = Math.min(Math.max(baseDelay(xhr), MIN_DELAY_MS), MAX_DELAY_MS);
    // A little random spread keeps a classroom from retrying in one burst.
    return Math.min(delay + Math.floor(Math.random() * JITTER_MS), MAX_DELAY_MS);
  }

  function clearTimer(elt) {
    if (timers.has(elt)) {
      clearTimeout(timers.get(elt));
      timers.delete(elt);
    }
  }

  function schedule(elt, xhr) {
    if (!isPoller(elt) || elt.isConnected === false) { return; }
    if (timers.has(elt)) { return; }
    timers.set(elt, setTimeout(function () {
      timers.delete(elt);
      if (elt.isConnected === false) { return; }
      htmx.trigger(elt, RETRY_EVENT);
    }, retryDelay(xhr)));
  }

  document.body.addEventListener('htmx:responseError', function (event) {
    var detail = event.detail || {};
    var status = detail.xhr ? detail.xhr.status : 0;
    // 429 and server errors are transient; other client errors will not heal.
    if (status === 429 || status >= 500) { schedule(detail.elt, detail.xhr); }
  });
  document.body.addEventListener('htmx:sendError', function (event) {
    schedule((event.detail || {}).elt, null);
  });
  document.body.addEventListener('htmx:timeout', function (event) {
    schedule((event.detail || {}).elt, null);
  });
  document.body.addEventListener('htmx:beforeCleanupElement', function (event) {
    clearTimer((event.detail || {}).elt);
  });
})();
