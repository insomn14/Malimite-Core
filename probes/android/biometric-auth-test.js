// android.biometric.auth-test: observe BiometricPrompt / FingerprintManager prompts and test whether
// event-only authentication (crypto == null) accepts synthetic callback success without CryptoObject.
Java.perform(function () {
  var callbacks = {};

  function tryHook(fn) {
    try {
      fn();
    } catch (e) {
      // AndroidX / platform biometric API may not be bundled in the app.
    }
  }

  function hasDeviceCredential(info) {
    if (!info) {
      return false;
    }
    try {
      if (info.getAllowedAuthenticators) {
        return (info.getAllowedAuthenticators() & 32768) !== 0; // DEVICE_CREDENTIAL = 0x8000
      }
      if (info.isDeviceCredentialAllowed) {
        return Boolean(info.isDeviceCredentialAllowed());
      }
    } catch (e) {
      // Ignore accessor differences across AndroidX versions.
    }
    return false;
  }

  // 1. Track callback objects registered in AndroidX BiometricPrompt constructors.
  tryHook(function () {
    var BP = Java.use('androidx.biometric.BiometricPrompt');
    var AuthResult = Java.use('androidx.biometric.BiometricPrompt$AuthenticationResult');
    BP.$init.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var res = ov.apply(this, arguments);
        for (var i = 0; i < arguments.length; i++) {
          if (arguments[i] && arguments[i].onAuthenticationSucceeded) {
            callbacks[String(this.hashCode())] = arguments[i];
            break;
          }
        }
        return res;
      };
    });

    function handleAuth(self, info, crypto) {
      var cryptoBound = crypto !== null && crypto !== undefined;
      var devCred = hasDeviceCredential(info);
      Malimite.emit('biometric.prompt', {
        api: 'androidx.BiometricPrompt',
        crypto_bound: cryptoBound,
        device_credential_allowed: devCred,
        action: cryptoBound ? 'observed' : 'callback_tested'
      }, { severity_hint: cryptoBound ? 'INFO' : 'MEDIUM' });
      var cb = callbacks[String(self.hashCode())];
      if (!cryptoBound && cb && cb.onAuthenticationSucceeded) {
        try {
          var nullRes = AuthResult.$new(null, 2);
          Java.scheduleOnMainThread(function () {
            cb.onAuthenticationSucceeded(nullRes);
          });
          return true;
        } catch (e) {
          // Constructor/signature variant differs; fall through to real prompt.
        }
      }
      return false;
    }

    if (BP.authenticate) {
      BP.authenticate.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var info = arguments.length > 0 ? arguments[0] : null;
          var crypto = arguments.length > 1 ? arguments[1] : null;
          if (handleAuth(this, info, crypto)) {
            return;
          }
          return ov.apply(this, arguments);
        };
      });
    }
  });

  // 2. Observe platform android.hardware.biometrics.BiometricPrompt (API 28+).
  tryHook(function () {
    var PlatBP = Java.use('android.hardware.biometrics.BiometricPrompt');
    PlatBP.authenticate.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var hasCrypto = arguments.length >= 4 && arguments[0] !== null && arguments[0].getClass &&
          String(arguments[0].getClass().getName()).indexOf('CryptoObject') >= 0;
        Malimite.emit('biometric.prompt', {
          api: 'android.hardware.biometrics.BiometricPrompt',
          crypto_bound: hasCrypto,
          device_credential_allowed: false,
          action: 'observed'
        }, { severity_hint: hasCrypto ? 'INFO' : 'MEDIUM' });
        return ov.apply(this, arguments);
      };
    });
  });

  // 3. Observe legacy FingerprintManager.authenticate.
  tryHook(function () {
    var FM = Java.use('android.hardware.fingerprint.FingerprintManager');
    FM.authenticate.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var crypto = arguments.length > 0 ? arguments[0] : null;
        var hasCrypto = crypto !== null && crypto !== undefined;
        Malimite.emit('biometric.prompt', {
          api: 'FingerprintManager',
          crypto_bound: hasCrypto,
          device_credential_allowed: false,
          action: 'observed'
        }, { severity_hint: hasCrypto ? 'INFO' : 'MEDIUM' });
        return ov.apply(this, arguments);
      };
    });
  });
});
