// android.storage.prefs-write: log SharedPreferences string writes. The value is never sent raw.
Java.perform(function () {
  var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
  Editor.putString.overload('java.lang.String', 'java.lang.String').implementation = function (name, value) {
    Malimite.emit('storage.prefs.write', {
      pref_name: String(name),
      value_info: Malimite.redact(value),
      type: 'string'
    });
    return this.putString(name, value);
  };
});
