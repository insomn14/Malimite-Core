// android.keystore.key-trace: observe KeyGenParameterSpec.Builder settings (observe-only).
Java.perform(function () {
  var specs = {};

  function meta(builder) {
    var k = String(builder.hashCode());
    if (!specs[k]) {
      specs[k] = {
        alias: null,
        purposes: null,
        user_auth_required: false,
        auth_validity_s: -1,
        extended_validity: false,
        invalidated_by_biometric_change: true,
        strongbox_backed: false
      };
    }
    return specs[k];
  }

  try {
    var Builder = Java.use('android.security.keystore.KeyGenParameterSpec$Builder');
    Builder.$init.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var res = ov.apply(this, arguments);
        var m = meta(this);
        m.alias = arguments.length > 0 ? String(arguments[0]) : null;
        m.purposes = arguments.length > 1 ? Number(arguments[1]) : null;
        return res;
      };
    });
    if (Builder.setUserAuthenticationRequired) {
      var setAuth = Builder.setUserAuthenticationRequired.overload('boolean');
      setAuth.implementation = function (req) {
        meta(this).user_auth_required = Boolean(req);
        return setAuth.call(this, req);
      };
    }
    if (Builder.setUserAuthenticationValidityDurationSeconds) {
      var setDur = Builder.setUserAuthenticationValidityDurationSeconds.overload('int');
      setDur.implementation = function (sec) {
        var s = Number(sec);
        var m = meta(this);
        m.auth_validity_s = s;
        m.extended_validity = s >= 60;
        return setDur.call(this, sec);
      };
    }
    if (Builder.setInvalidatedByBiometricEnrollment) {
      var setInv = Builder.setInvalidatedByBiometricEnrollment.overload('boolean');
      setInv.implementation = function (inv) {
        meta(this).invalidated_by_biometric_change = Boolean(inv);
        return setInv.call(this, inv);
      };
    }
    if (Builder.setIsStrongBoxBacked) {
      var setSb = Builder.setIsStrongBoxBacked.overload('boolean');
      setSb.implementation = function (sb) {
        meta(this).strongbox_backed = Boolean(sb);
        return setSb.call(this, sb);
      };
    }
    var build = Builder.build.overload();
    build.implementation = function () {
      var m = meta(this);
      delete specs[String(this.hashCode())];
      Malimite.emit('keystore.key.generate', m, {
        severity_hint: !m.user_auth_required || m.extended_validity ? 'MEDIUM' : 'INFO'
      });
      return build.call(this);
    };
  } catch (e) {
    // KeyGenParameterSpec unavailable (pre-API 23 or unsupported classloader).
  }
});
