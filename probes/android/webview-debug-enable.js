// android.webview.debug-enable: enable WebView remote debugging for Chrome/DevTools inspection and
// record native Java objects exposed to JavaScript via addJavascriptInterface (intrusiveness=active).
Java.perform(function () {
  function tryHook(fn) {
    try {
      fn();
    } catch (e) {
      // WebView API unavailable on this process.
    }
  }

  tryHook(function () {
    var WV = Java.use('android.webkit.WebView');
    if (WV.setWebContentsDebuggingEnabled) {
      Java.scheduleOnMainThread(function () {
        try {
          WV.setWebContentsDebuggingEnabled(true);
        } catch (e) {
          // Process may not own a WebView instance yet.
        }
      });
      var dbg = WV.setWebContentsDebuggingEnabled.overload('boolean');
      dbg.implementation = function () {
        return dbg.call(this, true);
      };
    }
    if (WV.addJavascriptInterface) {
      var addJs = WV.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String');
      addJs.implementation = function (obj, name) {
        var cls = obj ? String(obj.getClass().getName()) : null;
        Malimite.emit('webview.js_bridge', {
          interface_name: String(name || ''),
          object_class: cls,
          debugging_enabled: true
        }, { severity_hint: 'HIGH' });
        return addJs.call(this, obj, name);
      };
    }
  });
});
