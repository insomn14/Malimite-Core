// android.detect.emulator-debug-bypass: defeat common Android emulator and debugger checks
// so apps run under lab emulators and attached debuggers (intrusiveness=bypass).
Java.perform(function () {
  var EMU_FILES = /^(\/dev\/socket\/qemud|\/dev\/qemu_pipe|\/sys\/qemu_trace|\/system\/bin\/qemu-props|\/system\/lib\/libc_malloc_debug_qemu\.so)$/;
  var EMU_PROPS = {
    'ro.kernel.qemu': '0',
    'ro.boot.qemu': '0',
    'init.svc.qemud': '',
    'init.svc.qemu-props': '',
    'ro.hardware': 'qcom',
    'ro.product.model': 'Pixel 7'
  };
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
      // Missing class or hidden API on this Android build.
    }
  }

  // 1. Hide attached debugger from android.os.Debug checks.
  tryHook(function () {
    var Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.overload().implementation = function () {
      report('detect.debug', 'Debug.isDebuggerConnected', null);
      return false;
    };
    if (Debug.waitingForDebugger) {
      Debug.waitingForDebugger.overload().implementation = function () {
        report('detect.debug', 'Debug.waitingForDebugger', null);
        return false;
      };
    }
  });

  // 2. Strip FLAG_DEBUGGABLE bit when the app inspects its own ApplicationInfo.flags.
  tryHook(function () {
    var PM = Java.use('android.app.ApplicationPackageManager');
    var getApp = PM.getApplicationInfo.overload('java.lang.String', 'int');
    getApp.implementation = function (pkg, flags) {
      var info = getApp.call(this, pkg, flags);
      if (info && (info.flags.value & 2) !== 0) {
        info.flags.value = info.flags.value & ~2;
        report('detect.debug', 'ApplicationInfo.FLAG_DEBUGGABLE', String(pkg));
      }
      return info;
    };
  });

  // 3. Hide qemu / emulator device files.
  tryHook(function () {
    var File = Java.use('java.io.File');
    var exists = File.exists.overload();
    exists.implementation = function () {
      var p = String(this.getAbsolutePath());
      if (EMU_FILES.test(p)) {
        report('detect.emulator', 'File.exists', p);
        return false;
      }
      return exists.call(this);
    };
  });

  // 4. Spoof qemu / emulator SystemProperties lookups when present.
  tryHook(function () {
    var SP = Java.use('android.os.SystemProperties');
    SP.get.overload('java.lang.String').implementation = function (k) {
      var key = String(k || '');
      if (Object.prototype.hasOwnProperty.call(EMU_PROPS, key)) {
        var realVal = String(this.get(k));
        if (/qemu|goldfish|ranchu|sdk|generic|1/i.test(realVal)) {
          report('detect.emulator', 'SystemProperties.get', key);
          return EMU_PROPS[key];
        }
      }
      return this.get(k);
    };
  });

  // 5. Replace well-known emulator TelephonyManager identifiers if checked.
  tryHook(function () {
    var TM = Java.use('android.telephony.TelephonyManager');
    if (TM.getNetworkOperatorName) {
      TM.getNetworkOperatorName.overload().implementation = function () {
        var realOp = String(this.getNetworkOperatorName() || '');
        if (/^android$/i.test(realOp)) {
          report('detect.emulator', 'TelephonyManager.getNetworkOperatorName', realOp);
          return 'CarrierNet';
        }
        return realOp;
      };
    }
    if (TM.getDeviceId) {
      TM.getDeviceId.overload().implementation = function () {
        var realId = this.getDeviceId();
        if (realId && /^0+$/.test(String(realId))) {
          report('detect.emulator', 'TelephonyManager.getDeviceId', 'zeroes');
          return '358240051111110';
        }
        return realId;
      };
    }
  });
});
