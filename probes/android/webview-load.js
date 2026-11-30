// android.webview.load: log URLs passed to WebView.loadUrl. The query string is dropped.
Java.perform(function () {
  var WebView = Java.use('android.webkit.WebView');
  WebView.loadUrl.overload('java.lang.String').implementation = function (url) {
    var info = { scheme: null, host: null, path: null, has_query: false };
    var m = /^([a-z][a-z0-9+.-]*):\/\/([^\/?#]*)([^?#]*)([?#]?)/i.exec(String(url));
    if (m) {
      info.scheme = m[1].toLowerCase();
      info.host = m[2].replace(/^.*@/, '');
      info.path = m[3];
      info.has_query = m[4] === '?';
    }
    Malimite.emit('webview.load', info, { severity_hint: info.scheme === 'http' ? 'MEDIUM' : 'INFO' });
    return this.loadUrl(url);
  };
});
