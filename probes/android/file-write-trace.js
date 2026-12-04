// android.storage.file-write: log files opened for writing through any FileOutputStream(String|File[, append]).
// Java constructors delegate (FileOutputStream(String) calls this(File, boolean)), so a per-thread depth counter
// lets the outermost hooked constructor emit once and keeps the nested ones quiet.
Java.perform(function () {
  var FOS = Java.use('java.io.FileOutputStream');
  var depth = {};
  function hook(types, pathOf) {
    var ov = FOS.$init.overload.apply(FOS.$init, types);
    ov.implementation = function () {
      var tid = Process.getCurrentThreadId();
      if (!depth[tid]) {
        // Observe only: a failure here must never stop the app's real constructor from running.
        try {
          var target = arguments[0];
          Malimite.emit('storage.file.write', {
            path: target === null ? null : pathOf(target),
            append: types.length === 2 ? Boolean(arguments[1]) : false,
            via: 'FileOutputStream'
          });
        } catch (e) {}
      }
      depth[tid] = (depth[tid] || 0) + 1;
      try {
        return ov.apply(this, arguments);
      } finally {
        if (--depth[tid] === 0) {
          delete depth[tid];
        }
      }
    };
  }
  function str(p) { return String(p); }
  function abs(f) { return String(f.getAbsolutePath()); }
  hook(['java.lang.String'], str);
  hook(['java.lang.String', 'boolean'], str);
  hook(['java.io.File'], abs);
  hook(['java.io.File', 'boolean'], abs);
});
