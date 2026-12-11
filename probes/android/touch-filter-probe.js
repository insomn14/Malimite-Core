// android.ui.touch-filter-probe: inspect tapjacking touch-filtering configuration and test
// View.onFilterTouchEventForSecurity against obscured motion events (intrusiveness=active).
Java.perform(function () {
  var reported = {};

  function report(layer, viewClass, filtered, extra) {
    var key = layer + '|' + viewClass + '|' + String(filtered);
    if (reported[key]) {
      return;
    }
    reported[key] = true;
    Malimite.emit('runtime.touch_filter', {
      layer: layer,
      view_class: viewClass,
      filtered: Boolean(filtered),
      detail: extra || null
    }, { severity_hint: filtered ? 'INFO' : 'MEDIUM' });
  }

  try {
    var View = Java.use('android.view.View');
    if (View.setFilterTouchesWhenObscured) {
      var setFilter = View.setFilterTouchesWhenObscured.overload('boolean');
      setFilter.implementation = function (enabled) {
        report('View.setFilterTouchesWhenObscured', String(this.getClass().getName()), Boolean(enabled), 'configured');
        return setFilter.call(this, enabled);
      };
    }
    if (View.onFilterTouchEventForSecurity) {
      var onFilter = View.onFilterTouchEventForSecurity.overload('android.view.MotionEvent');
      onFilter.implementation = function (ev) {
        var allowed = onFilter.call(this, ev);
        var flags = ev ? ev.getFlags() : 0;
        var obscured = (flags & 0x1) !== 0 || (flags & 0x2) !== 0;
        if (obscured || !allowed) {
          report('View.onFilterTouchEventForSecurity', String(this.getClass().getName()), !allowed,
            'obscured=' + obscured + ',flags=0x' + (flags >>> 0).toString(16));
        }
        return allowed;
      };
    }
  } catch (e) {
    // View class hook failed in non-UI process.
  }
});
