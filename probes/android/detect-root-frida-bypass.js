// android.detect.root-frida-bypass: defeat common Android root and Frida artifact checks so protected
// apps stay runnable in authorized lab sessions (intrusiveness=bypass; gated by launcher confirmation).
Java.perform(function () {
  var ROOT_PATH = /(^|\/)(su|magisk|busybox|daemonsu)$|\/(xbin|sbin|su\/bin)\/su$|\/(magisk|supersu|superuser\.apk)/i;
  var FRIDA_PATH = /frida|gum-js-loop|linjector|re\.frida/i;
  var ROOT_PKGS = new Set([
    'com.topjohnwu.magisk', 'eu.chainfire.supersu', 'com.noshufou.android.su',
    'com.koushikdutta.superuser', 'com.thirdparty.superuser', 'com.yellowes.su',
    'de.robv.android.xposed.installer', 'org.meowcat.edxposed.manager', 'io.github.vvb2060.magisk'
  ]);
  var reported = {};

  function report(kind, layer, target) {
    var key = kind + '|' + layer + '|' + (target || '');
    if (reported[key]) {
      return;
    }
    reported[key] = true;
    Malimite.emit(kind, {
      layer: layer,
      target: target ? String(target) : null,
      action: 'bypassed',
      bypassed: true
    });
  }

  function tryHook(fn) {
    try {
      fn();
    } catch (e) {
      // Class or overload absent on this API level / app build.
    }
  }

  // 1. Hide common root / Frida paths from java.io.File existence and read checks.
  tryHook(function () {
    var File = Java.use('java.io.File');
    var exists = File.exists.overload();
    exists.implementation = function () {
      var p = String(this.getAbsolutePath());
      if (ROOT_PATH.test(p)) {
        report('detect.root', 'File.exists', p);
        return false;
      }
      if (FRIDA_PATH.test(p)) {
        report('detect.frida', 'File.exists', p);
        return false;
      }
      return exists.call(this);
    };
    var canRead = File.canRead.overload();
    canRead.implementation = function () {
      var p = String(this.getAbsolutePath());
      if (ROOT_PATH.test(p)) {
        report('detect.root', 'File.canRead', p);
        return false;
      }
      if (FRIDA_PATH.test(p)) {
        report('detect.frida', 'File.canRead', p);
        return false;
      }
      return canRead.call(this);
    };
  });

  // 2. Normalize Build.TAGS from test-keys to release-keys.
  tryHook(function () {
    var Build = Java.use('android.os.Build');
    var tags = String(Build.TAGS.value || '');
    if (tags.indexOf('test-keys') >= 0) {
      Build.TAGS.value = 'release-keys';
      report('detect.root', 'Build.TAGS', tags);
    }
  });

  // 3. Neutralize Runtime.exec probes looking for su / magisk / busybox binaries.
  tryHook(function () {
    var Runtime = Java.use('java.lang.Runtime');
    var IOException = Java.use('java.io.IOException');
    var CMD_ROOT = /(^|\s|\/)(su|which\s+su|magisk|busybox)(\s|$)/i;
    function interceptCmd(cmd) {
      if (cmd && CMD_ROOT.test(cmd)) {
        report('detect.root', 'Runtime.exec', cmd.slice(0, 120));
        throw IOException.$new('Cannot run program "su": error=2, No such file or directory');
      }
    }
    var execStr = Runtime.exec.overload('java.lang.String');
    execStr.implementation = function (cmd) {
      interceptCmd(String(cmd));
      return execStr.call(this, cmd);
    };
    var execArr = Runtime.exec.overload('[Ljava.lang.String;');
    execArr.implementation = function (arr) {
      var joined = arr ? Array.prototype.join.call(arr, ' ') : '';
      interceptCmd(String(joined));
      return execArr.call(this, arr);
    };
  });

  // 4. Hide root management packages from ApplicationPackageManager queries.
  tryHook(function () {
    var PM = Java.use('android.app.ApplicationPackageManager');
    var NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');
    var getPkg = PM.getPackageInfo.overload('java.lang.String', 'int');
    getPkg.implementation = function (pkg, flags) {
      var name = String(pkg);
      if (ROOT_PKGS.has(name)) {
        report('detect.root', 'PackageManager.getPackageInfo', name);
        throw NameNotFound.$new(name);
      }
      return getPkg.call(this, pkg, flags);
    };
  });

  // 5. Defeat RootBeer checks when bundled by the app.
  tryHook(function () {
    var RB = Java.use('com.scottyab.rootbeer.RootBeer');
    ['isRooted', 'isRootedWithoutBusyBoxCheck', 'detectRootManagementApps',
      'detectPotentiallyDangerousApps', 'checkForBinary', 'checkForDangerousProps',
      'checkForRWPaths', 'checkSuExists', 'checkForMagiskBinary'].forEach(function (m) {
      if (!RB[m]) {
        return;
      }
      RB[m].overloads.forEach(function (ov) {
        ov.implementation = function () {
          report('detect.root', 'RootBeer.' + m, null);
          return false;
        };
      });
    });
  });

  // 6. Block loopback probes targeting default frida-server ports (27042 / 27043).
  tryHook(function () {
    var Socket = Java.use('java.net.Socket');
    var ConnectEx = Java.use('java.net.ConnectException');
    var ctor = Socket.$init.overload('java.lang.String', 'int');
    ctor.implementation = function (host, port) {
      var h = String(host || '');
      if ((h === '127.0.0.1' || h === 'localhost') && (port === 27042 || port === 27043)) {
        report('detect.frida', 'Socket.init', h + ':' + port);
        throw ConnectEx.$new('Connection refused');
      }
      return ctor.call(this, host, port);
    };
  });
});
