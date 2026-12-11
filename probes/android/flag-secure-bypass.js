// android.ui.flag-secure-bypass: observe and clear WindowManager.LayoutParams.FLAG_SECURE (0x2000)
// and SurfaceView.setSecure so UI inspection and screenshots work during dynamic sessions (intrusiveness=active).
Java.perform(function () {
  var FLAG_SECURE = 0x2000;
  var reported = {};

  function report(layer, detail) {
    var key = layer + '|' + (detail || '');
    if (reported[key]) {
      return;
    }
    reported[key] = true;
    Malimite.emit('runtime.flag_secure', {
      layer: layer,
      detail: detail ? String(detail) : null,
      action: 'cleared_flag_secure',
      bypassed: true
    }, { severity_hint: 'INFO' });
  }

  function tryHook(fn) {
    try {
      fn();
    } catch (e) {
      // Class or method unavailable on this API level.
    }
  }

  tryHook(function () {
    var Win = Java.use('android.view.Window');
    var setFlags = Win.setFlags.overload('int', 'int');
    setFlags.implementation = function (flags, mask) {
      if ((flags & FLAG_SECURE) !== 0 && (mask & FLAG_SECURE) !== 0) {
        report('Window.setFlags', 'flags=0x' + (flags >>> 0).toString(16));
        flags = flags & ~FLAG_SECURE;
      }
      return setFlags.call(this, flags, mask);
    };
    var addFlags = Win.addFlags.overload('int');
    addFlags.implementation = function (flags) {
      if ((flags & FLAG_SECURE) !== 0) {
        report('Window.addFlags', 'flags=0x' + (flags >>> 0).toString(16));
        flags = flags & ~FLAG_SECURE;
      }
      if (flags === 0) {
        return;
      }
      return addFlags.call(this, flags);
    };
  });

  tryHook(function () {
    var SurfaceView = Java.use('android.view.SurfaceView');
    if (SurfaceView.setSecure) {
      var setSec = SurfaceView.setSecure.overload('boolean');
      setSec.implementation = function (isSecure) {
        if (isSecure) {
          report('SurfaceView.setSecure', 'true->false');
        }
        return setSec.call(this, false);
      };
    }
  });
});
