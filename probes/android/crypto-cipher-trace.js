// android.crypto.cipher-trace: log every Cipher.getInstance(String) call with its transformation.
Java.perform(function () {
  var Cipher = Java.use('javax.crypto.Cipher');
  Cipher.getInstance.overload('java.lang.String').implementation = function (transformation) {
    var t = String(transformation);
    // A bare "AES" has no mode: Android's provider defaults to ECB, so it is flagged as medium.
    var severity = /DES|RC4|ARC4|ECB/i.test(t) ? 'HIGH' : (/^AES$/i.test(t) ? 'MEDIUM' : 'INFO');
    Malimite.emit('crypto.cipher.init', { algorithm: t }, { severity_hint: severity });
    return this.getInstance(transformation);
  };
});
