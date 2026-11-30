// android.ipc.intent-recv: log the intent an Activity receives. Extra values are not read.
Java.perform(function () {
  var Activity = Java.use('android.app.Activity');
  Activity.onCreate.overload('android.os.Bundle').implementation = function (bundle) {
    var intent = this.getIntent();
    var action = intent ? intent.getAction() : null;
    var extras = intent ? intent.getExtras() : null;
    Malimite.emit('ipc.intent.recv', {
      component: String(this.getClass().getName()),
      action: action ? String(action) : null,
      has_data: intent ? intent.getData() !== null : false,
      extras_count: extras ? extras.size() : 0
    });
    return this.onCreate(bundle);
  };
});
