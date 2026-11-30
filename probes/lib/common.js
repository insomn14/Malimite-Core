// Shared helpers for every probe. The runner puts this once at the top of one Frida script, then
// wraps each probe body in its own function that defines `Malimite` (see docs/dynamic-analysis/PROTOCOL.md):
//   Malimite.emit(kind, data, opts) sends one event; the probe id is filled in for you.
//   Malimite.redact(value) summarizes a value that may be secret. Never put a raw secret in `data`.
// Probes are observe-only: they call the original method and return its result unchanged.
// One script per session is deliberate: two separate scripts in one Android process crashed the app.

function makeMalimite(probeId, opts) {
  var maxPerSec = (opts && opts.maxPerSec) || 50;
  var windowStart = 0;
  var sentInWindow = 0;
  var droppedSinceLast = 0;

  function allow() {
    var now = Date.now();
    if (now - windowStart >= 1000) {
      windowStart = now;
      sentInWindow = 0;
    }
    if (sentInWindow >= maxPerSec) {
      return false;
    }
    sentInWindow++;
    return true;
  }

  function threadName() {
    try {
      return String(Java.use('java.lang.Thread').currentThread().getName());
    } catch (e) {
      return null;
    }
  }

  function stack() {
    try {
      var frames = Java.use('java.lang.Thread').currentThread().getStackTrace();
      var out = [];
      for (var i = 0; i < frames.length && out.length < 16; i++) {
        var f = frames[i];
        var cls = String(f.getClassName());
        if (cls.indexOf('java.lang.Thread') === 0 || cls.indexOf('dalvik.') === 0) {
          continue;
        }
        out.push(cls + '.' + String(f.getMethodName()) + '(' + (f.getFileName() || '?') + ':' + f.getLineNumber() + ')');
      }
      return out;
    } catch (e) {
      return [];
    }
  }

  function sha8(s) {
    var md = Java.use('java.security.MessageDigest').getInstance('SHA-256');
    var bytes = md.digest(Java.use('java.lang.String').$new(s).getBytes('UTF-8'));
    var hex = '';
    for (var i = 0; i < 4; i++) {
      hex += ('0' + (bytes[i] & 0xff).toString(16)).slice(-2);
    }
    return hex;
  }

  function redact(value) {
    if (value === null || value === undefined) {
      return null;
    }
    var s = String(value);
    return {
      len: s.length,
      sha256_8: sha8(s),
      preview_masked: '*'.repeat(Math.min(s.length, 8))
    };
  }

  function emit(kind, data, extra) {
    if (!allow()) {
      droppedSinceLast++;
      return;
    }
    var ev = {
      kind: kind,
      probe_id: probeId,
      data: data || {},
      stack: stack(),
      thread: threadName(),
      dropped_before: droppedSinceLast
    };
    if (extra && extra.severity_hint) {
      ev.severity_hint = extra.severity_hint;
    }
    droppedSinceLast = 0;
    send({ type: 'event', event: ev });
  }

  return { emit: emit, redact: redact };
}
