// android.clipboard.write-trace: observe ClipboardManager.setPrimaryClip writes (observe-only).
// Never emits raw clipboard contents — uses Malimite.redact on clip text.
Java.perform(function () {
  try {
    var CM = Java.use('android.content.ClipboardManager');
    var setClip = CM.setPrimaryClip.overload('android.content.ClipData');
    setClip.implementation = function (clip) {
      var label = null;
      var itemCount = 0;
      var textSummary = null;
      try {
        if (clip) {
          var desc = clip.getDescription();
          label = desc && desc.getLabel() ? String(desc.getLabel()) : null;
          itemCount = Number(clip.getItemCount());
          if (itemCount > 0) {
            var item = clip.getItemAt(0);
            var txt = item && item.getText ? item.getText() : null;
            if (txt !== null && txt !== undefined) {
              textSummary = Malimite.redact(String(txt));
            }
          }
        }
      } catch (e) {
        // Ignore ClipData inspection failure and still pass the call through.
      }
      Malimite.emit('clipboard.write', {
        label: label,
        item_count: itemCount,
        clip_redacted: textSummary
      }, { severity_hint: 'INFO' });
      return setClip.call(this, clip);
    };
  } catch (e) {
    // ClipboardManager unavailable in this process.
  }
});
