// android.storage.file-write: log FileOutputStream constructions (files opened for writing).
Java.perform(function () {
  var FOS = Java.use('java.io.FileOutputStream');
  FOS.$init.overload('java.lang.String').implementation = function (path) {
    Malimite.emit('storage.file.write', { path: String(path), via: 'FileOutputStream' });
    return this.$init(path);
  };
  FOS.$init.overload('java.io.File').implementation = function (file) {
    Malimite.emit('storage.file.write', { path: String(file.getAbsolutePath()), via: 'FileOutputStream' });
    return this.$init(file);
  };
});
