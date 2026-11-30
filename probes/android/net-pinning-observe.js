// android.net.pinning-observe: report when the app's own pinning (OkHttp CertificatePinner) or the
// platform trust check rejects a certificate. Observe-only: the original method runs and any exception is
// rethrown unchanged, so pinning keeps working exactly as without the probe.
Java.perform(function () {
  function report(layer, host, err) {
    Malimite.emit('net.tls.pin', {
      layer: layer,
      host: host ? String(host) : null,
      error: String(err).slice(0, 200),
      likely_pinning: layer === 'okhttp.CertificatePinner',
      side: 'client'
    });
  }

  try {
    var Pinner = Java.use('okhttp3.CertificatePinner');
    Pinner.check.overload('java.lang.String', 'java.util.List').implementation = function (host, certs) {
      try {
        return this.check(host, certs);
      } catch (e) {
        report('okhttp.CertificatePinner', host, e);
        throw e;
      }
    };
  } catch (e) {
    // The app does not bundle OkHttp 3/4, or the method is obfuscated: nothing to observe on this layer.
  }

  try {
    var TM = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TM.verifyChain.implementation = function (untrusted, trustAnchors, host, clientAuth, ocspData, tlsSctData) {
      try {
        return this.verifyChain(untrusted, trustAnchors, host, clientAuth, ocspData, tlsSctData);
      } catch (e) {
        report('conscrypt.TrustManagerImpl', host, e);
        throw e;
      }
    };
  } catch (e) {
    // Different Conscrypt build: the OkHttp layer above still reports.
  }
});
