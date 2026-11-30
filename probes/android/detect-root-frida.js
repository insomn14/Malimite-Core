// android.detect.root-frida: log file-existence checks for root and Frida artifacts. Observe-only:
// the app still gets the real answer. Reports that the app looked for these artifacts, nothing more.
Java.perform(function () {
  var File = Java.use('java.io.File');
  var ROOT = /(^|\/)(su|magisk|busybox)$|\/(xbin|sbin)\/su$|\/magisk/i;
  var FRIDA = /frida|gum-js-loop|linjector|re\.frida/i;
  File.exists.overload().implementation = function () {
    var p = String(this.getAbsolutePath());
    if (ROOT.test(p)) {
      Malimite.emit('detect.root', { path: p }, { severity_hint: 'INFO' });
    } else if (FRIDA.test(p)) {
      Malimite.emit('detect.frida', { path: p }, { severity_hint: 'INFO' });
    }
    return this.exists();
  };
});
