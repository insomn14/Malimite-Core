// android.recon.control-fingerprint: observe-only pre-bypass security recon.
// Maps loaded native defense SDKs, non-platform TrustManagers/CertificatePinners, and live runtime
// control checks (root, Frida, debugger, FLAG_SECURE, biometric, WebView JS bridges) with app caller
// stack frames without modifying any behavior.
(function () {
  var NATIVE_PATTERNS = [
    { re: /rootbeer|toolchecker|bugsnag-root|scottyab/i, control: 'root_frida' },
    { re: /frida|gum-js|linjector/i, control: 'anti_frida' },
    { re: /dexguard|ixguard|promon|arxan|appsealing|bangcle|jiagu|ijiami|pairip|talsec|rasp/i, control: 'anti_tamper_sdk' },
    { re: /conscrypt|cronet|boringssl|libssl/i, control: 'tls_native' }
  ];
  var seen = {};

  function emitOnce(kind, control, key, data, severity) {
    var k = kind + '|' + control + '|' + key;
    if (seen[k]) {
      return;
    }
    seen[k] = true;
    var payload = Object.assign({ control: control }, data || {});
    Malimite.emit(kind, payload, { severity_hint: severity || 'INFO' });
  }

  // 1. Scan loaded native libraries for security / anti-tamper / TLS stacks (fast Process.enumerateModules).
  try {
    Process.enumerateModules().forEach(function (mod) {
      var name = String(mod.name || '');
      var path = String(mod.path || '');
      for (var i = 0; i < NATIVE_PATTERNS.length; i++) {
        var pat = NATIVE_PATTERNS[i];
        if (pat.re.test(name) || pat.re.test(path)) {
          emitOnce('runtime.recon', pat.control, name, {
            recon_type: 'native_module',
            module: name,
            path: path
          }, 'INFO');
          break;
        }
      }
    });
  } catch (e) {
    // Module enumeration skipped on restricted runtime.
  }

  Java.perform(function () {
    function appCaller() {
      try {
        var frames = Java.use('java.lang.Thread').currentThread().getStackTrace();
        for (var i = 0; i < frames.length; i++) {
          var cls = String(frames[i].getClassName() || '');
          if (!cls || /^(java\.|javax\.|dalvik\.|android\.|androidx\.|sun\.|com\.android\.)/.test(cls)) {
            continue;
          }
          return cls + '.' + String(frames[i].getMethodName()) + '(' + (frames[i].getFileName() || '?') + ':' + frames[i].getLineNumber() + ')';
        }
      } catch (e) {
        // Ignore stack inspection failures.
      }
      return null;
    }

    function tryHook(fn) {
      try {
        fn();
      } catch (e) {
        // Class/method absent in this build.
      }
    }

    // 2. Discover custom/obfuscated TrustManagers via ART's method index (no full class-list walk).
    tryHook(function () {
      Java.enumerateMethods('*!checkServerTrusted').forEach(function (group) {
        group.classes.forEach(function (c) {
          var cname = String(c.name || '');
          if (!/^(com\.android\.org\.conscrypt|android\.|java\.|javax\.|sun\.)/.test(cname)) {
            emitOnce('net.tls.pin', 'pinning', cname, {
              layer: 'recon.trust_manager',
              class_name: cname,
              action: 'recon_discovered'
            }, 'INFO');
          }
        });
      });
    });

    // 3. Discover OkHttp CertificatePinner calls passively.
    tryHook(function () {
      var Pinner = Java.use('okhttp3.CertificatePinner');
      if (Pinner.check) {
        Pinner.check.overloads.forEach(function (ov) {
          ov.implementation = function () {
            var host = arguments.length > 0 ? String(arguments[0] || '') : null;
            emitOnce('net.tls.pin', 'pinning', 'okhttp3|' + (host || ''), {
              layer: 'okhttp3.CertificatePinner',
              host: host,
              caller: appCaller(),
              action: 'recon_observed'
            }, 'INFO');
            return ov.apply(this, arguments);
          };
        });
      }
    });

    // 4. Observe root & Frida file probes and record the caller class.
    tryHook(function () {
      var File = Java.use('java.io.File');
      var ROOT = /(^|\/)(su|magisk|busybox|daemonsu)$|\/(xbin|sbin)\/su$|\/magisk/i;
      var FRIDA = /frida|gum-js-loop|linjector|re\.frida/i;
      var exists = File.exists.overload();
      exists.implementation = function () {
        var p = String(this.getAbsolutePath());
        if (ROOT.test(p)) {
          emitOnce('detect.root', 'root_frida', p, {
            layer: 'File.exists',
            path: p,
            caller: appCaller(),
            action: 'recon_observed'
          }, 'INFO');
        } else if (FRIDA.test(p)) {
          emitOnce('detect.frida', 'root_frida', p, {
            layer: 'File.exists',
            path: p,
            caller: appCaller(),
            action: 'recon_observed'
          }, 'INFO');
        }
        return exists.call(this);
      };
    });

    // 5. Observe debugger detection calls passively.
    tryHook(function () {
      var Debug = Java.use('android.os.Debug');
      var dbg = Debug.isDebuggerConnected.overload();
      dbg.implementation = function () {
        emitOnce('detect.debug', 'emulator_debug', 'Debug.isDebuggerConnected', {
          layer: 'Debug.isDebuggerConnected',
          caller: appCaller(),
          action: 'recon_observed'
        }, 'INFO');
        return dbg.call(this);
      };
    });

    // 6. Observe FLAG_SECURE setup on activities/windows without clearing it.
    tryHook(function () {
      var FLAG_SECURE = 0x2000;
      var Win = Java.use('android.view.Window');
      var setFlags = Win.setFlags.overload('int', 'int');
      setFlags.implementation = function (flags, mask) {
        if ((flags & FLAG_SECURE) !== 0 && (mask & FLAG_SECURE) !== 0) {
          emitOnce('runtime.recon', 'flag_secure', 'Window.setFlags', {
            recon_type: 'control_observed',
            layer: 'Window.setFlags',
            caller: appCaller()
          }, 'INFO');
        }
        return setFlags.call(this, flags, mask);
      };
      var addFlags = Win.addFlags.overload('int');
      addFlags.implementation = function (flags) {
        if ((flags & FLAG_SECURE) !== 0) {
          emitOnce('runtime.recon', 'flag_secure', 'Window.addFlags', {
            recon_type: 'control_observed',
            layer: 'Window.addFlags',
            caller: appCaller()
          }, 'INFO');
        }
        return addFlags.call(this, flags);
      };
    });

    // 7. Observe BiometricPrompt usage passively.
    tryHook(function () {
      var BP = Java.use('androidx.biometric.BiometricPrompt');
      if (BP.authenticate) {
        BP.authenticate.overloads.forEach(function (ov) {
          ov.implementation = function () {
            var cryptoBound = arguments.length > 1 && arguments[1] !== null && arguments[1] !== undefined;
            emitOnce('biometric.prompt', 'biometric', String(cryptoBound), {
              api: 'androidx.BiometricPrompt',
              crypto_bound: cryptoBound,
              caller: appCaller(),
              action: 'recon_observed'
            }, cryptoBound ? 'INFO' : 'MEDIUM');
            return ov.apply(this, arguments);
          };
        });
      }
    });

    // 8. Observe WebView JS bridges passively.
    tryHook(function () {
      var WV = Java.use('android.webkit.WebView');
      if (WV.addJavascriptInterface) {
        var addJs = WV.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String');
        addJs.implementation = function (obj, name) {
          emitOnce('webview.js_bridge', 'webview_js', String(name || ''), {
            interface_name: String(name || ''),
            object_class: obj ? String(obj.getClass().getName()) : null,
            caller: appCaller()
          }, 'MEDIUM');
          return addJs.call(this, obj, name);
        };
      }
    });
  });
})();
