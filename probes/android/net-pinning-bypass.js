// android.net.pinning-bypass: defeat certificate/public-key pinning so the proxy can capture the traffic of a
// pinned app (intrusiveness=bypass; the web service and the runner both require an explicit human confirmation
// before this probe loads). This DOES change app behavior: the app will trust the proxy's CA where it would
// normally refuse. It hooks the platform trust paths, the app's own TrustManagers and OkHttp's CertificatePinner,
// and WebView SSL-error handling. Every hook is guarded, so a class that is not present never breaks the rest.
//
// One event is emitted per bypass, kind net.tls.pin with action 'bypassed' and the host when it is known. These
// events deliberately do NOT set likely_pinning, so the traffic analyzer never reports a bypassed host as
// "pinning observed, traffic not captured".
Java.perform(function () {
  var reported = {};
  function report(layer, host) {
    var key = layer + '|' + (host || '');
    if (reported[key]) {
      return;  // one event per (layer, host): a busy app calls these thousands of times
    }
    reported[key] = true;
    Malimite.emit('net.tls.pin', {
      layer: layer,
      host: host ? String(host) : null,
      action: 'bypassed',
      bypassed: true,
      side: 'client'
    });
  }

  function tryHook(fn) {
    try {
      fn();
    } catch (e) {
      // The class or overload is absent in this app/Android build: nothing to bypass on this layer.
    }
  }

  // 1. Conscrypt platform trust: verifyChain and checkTrustedRecursive are where the chain is actually validated.
  //    Returning the untrusted chain as "trusted" makes every server certificate acceptable.
  tryHook(function () {
    var TM = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    if (TM.verifyChain) {
      TM.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
        report('conscrypt.TrustManagerImpl.verifyChain', host);
        return untrustedChain;
      };
    }
    if (TM.checkTrustedRecursive) {
      TM.checkTrustedRecursive.implementation = function (certs, ocspData, tlsSctData, host, clientAuth, used) {
        report('conscrypt.TrustManagerImpl.checkTrustedRecursive', host);
        return Java.use('java.util.ArrayList').$new();
      };
    }
  });

  // 2. App-supplied TrustManagers via SSLContext.init: replace them with one that trusts everything, so pinning
  //    built on a custom TrustManager never runs. The host is not known at init time.
  tryHook(function () {
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var TrustManager = Java.registerClass({
      name: 'io.malimite.TrustAll',
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var init = SSLContext.init.overload(
      '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
    init.implementation = function (km, tm, sr) {
      report('javax.net.ssl.SSLContext.init', null);
      return init.call(this, km, [TrustManager.$new()], sr);
    };
  });

  // 3. The app's own X509TrustManager implementations: checkServerTrusted is the usual home of a manual pin
  //    comparison. Every loaded implementor is neutralized, including the ones obfuscation renamed.
  //    Only classes that declare checkServerTrusted, found by ART's method index: wrapping every loaded class with
  //    Java.use blocks the agent for minutes when attaching to an app that is already running (thousands of classes).
  tryHook(function () {
    var found = [];
    Java.enumerateMethods('*!checkServerTrusted').forEach(function (group) {
      group.classes.forEach(function (c) { found.push([group.loader, c.name]); });
    });
    found.forEach(function (entry) {
      var name = entry[1];
      tryHook(function () {
        var klass = (entry[0] === null ? Java : Java.ClassFactory.get(entry[0])).use(name);
        if (!klass.class.getInterfaces) {
          return;
        }
        var ifaces = klass.class.getInterfaces();
        for (var i = 0; i < ifaces.length; i++) {
          if (String(ifaces[i].getName()) !== 'javax.net.ssl.X509TrustManager') {
            continue;
          }
          if (!klass.checkServerTrusted) {
            return;
          }
          klass.checkServerTrusted.overloads.forEach(function (ov) {
            ov.implementation = function () {
              report('app.X509TrustManager:' + name, null);
              // Returning normally (no throw) accepts the chain. checkServerTrusted is void in most overloads;
              // the List<X509Certificate> overload (OkHttp's Android platform) wants a non-null list back.
              return ov.returnType && String(ov.returnType.className) === 'java.util.List'
                ? Java.use('java.util.ArrayList').$new() : undefined;
            };
          });
          return;
        }
      });
    });
  });

  // 4. HttpsURLConnection trust shortcuts: a custom SSLSocketFactory or HostnameVerifier is how pinning is wired
  //    into java.net. Swallowing these keeps the default (now trust-all) factory and a pass-all verifier.
  tryHook(function () {
    var Https = Java.use('javax.net.ssl.HttpsURLConnection');
    var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
    var PassAll = Java.registerClass({
      name: 'io.malimite.PassAllVerifier',
      implements: [HostnameVerifier],
      methods: { verify: function () { return true; } }
    });
    if (Https.setDefaultHostnameVerifier) {
      Https.setDefaultHostnameVerifier.implementation = function () {
        report('javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier', null);
        return this.setDefaultHostnameVerifier(PassAll.$new());
      };
    }
    if (Https.setHostnameVerifier) {
      Https.setHostnameVerifier.implementation = function () {
        report('javax.net.ssl.HttpsURLConnection.setHostnameVerifier', null);
        return this.setHostnameVerifier(PassAll.$new());
      };
    }
    if (Https.setSSLSocketFactory) {
      Https.setSSLSocketFactory.implementation = function () {
        report('javax.net.ssl.HttpsURLConnection.setSSLSocketFactory', null);
        // Drop the app's pinned factory: keep whatever the default is after SSLContext.init was neutralized.
      };
    }
  });

  // 5. OkHttp CertificatePinner (3.x/4.x/5.x): the single class behind most Android pinning. In OkHttp 4+, Kotlin
  //    compiles the internal helper as `check$okhttp`. Returning without throwing accepts the certificate.
  tryHook(function () {
    var Pinner = Java.use('okhttp3.CertificatePinner');
    ['check', 'check$okhttp'].forEach(function (mname) {
      if (!Pinner[mname]) return;
      Pinner[mname].overloads.forEach(function (ov) {
        var params = ov.argumentTypes;
        var hostIsString = params.length && String(params[0].className) === 'java.lang.String';
        ov.implementation = function () {
          report('okhttp3.CertificatePinner.' + mname, hostIsString ? arguments[0] : null);
          // void overloads: just return. No throw means the pin check passed.
        };
      });
    });
  });

  // 5b. Android Network Security Config pinning & Conscrypt CertPinManager (Android 7+ network_security_config).
  tryHook(function () {
    var NSTM = Java.use('android.security.net.config.NetworkSecurityTrustManager');
    if (NSTM.checkPins) {
      NSTM.checkPins.implementation = function () {
        report('android.security.net.config.NetworkSecurityTrustManager.checkPins', null);
      };
    }
    if (NSTM.checkServerTrusted) {
      NSTM.checkServerTrusted.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var host = ov.argumentTypes.length >= 3 && String(ov.argumentTypes[2].className) === 'java.lang.String'
            ? arguments[2] : null;
          report('android.security.net.config.NetworkSecurityTrustManager.checkServerTrusted', host);
          return ov.returnType && String(ov.returnType.className) === 'java.util.List'
            ? Java.use('java.util.ArrayList').$new() : undefined;
        };
      });
    }
  });
  tryHook(function () {
    var PinMgr = Java.use('com.android.org.conscrypt.CertPinManager');
    if (PinMgr.checkChainPinning) {
      PinMgr.checkChainPinning.overloads.forEach(function (ov) {
        ov.implementation = function () {
          report('com.android.org.conscrypt.CertPinManager.checkChainPinning',
            ov.argumentTypes.length && String(ov.argumentTypes[0].className) === 'java.lang.String' ? arguments[0] : null);
        };
      });
    }
  });

  // 6. WebView: a page shown in a WebView validates TLS through WebViewClient.onReceivedSslError. Proceeding
  //    accepts the (otherwise rejected) proxy certificate so the WebView's traffic is captured too.
  tryHook(function () {
    var Client = Java.use('android.webkit.WebViewClient');
    Client.onReceivedSslError.implementation = function (view, handler, error) {
      report('android.webkit.WebViewClient.onReceivedSslError', error && error.getUrl ? error.getUrl() : null);
      handler.proceed();
    };
  });
});
