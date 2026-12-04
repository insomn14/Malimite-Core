# Probes

A probe is a manifest (`<platform>/<name>.yaml`) plus a script (`<platform>/<name>.js`). Shared
helpers live in `lib/common.js`. The manifest is validated by `ProbeManifest` in
`web/app/dynamic/models.py`; the shape is documented in `docs/dynamic-analysis/PLAN.md` (section 4.1).

## Rules for probe scripts

- **Observe only.** Call the original method and return its result unchanged. A passive probe
  never changes what the app does. The one exception is a probe declared `intrusiveness: bypass`
  (e.g. `net-pinning-bypass`), which deliberately disables a control; it is never auto-selected,
  needs an explicit human confirmation at the launcher, and the runner refuses to load it unless
  the start command carries `bypass_confirmed`.
- **Emit through `Malimite.emit(kind, data, opts)`.** The helper fills in the probe id and applies
  the rate limit. Kinds must come from the catalog in `docs/dynamic-analysis/PROTOCOL.md`, section 2,
  and must be listed in the manifest's `emits`.
- **Never put a raw secret in `data`.** Use `Malimite.redact(value)`, which returns length, a
  short hash, and a fully masked preview. Keys named `key`, `secret`, `password`, `token`,
  `plaintext` or `value` are rejected at the top level of `data`.
- **Keep `data` small.** Record names, sizes, and hosts. Do not record bodies.
- **Use `this.method(...)` to call the original** inside an overload's implementation, as in the
  shipped probes.

## Adding a probe

1. Write `<name>.yaml` with `id: android.<area>.<name>`, `version: MAJOR.MINOR.PATCH`, and the
   `tests.rules` it supports. Every rule id must exist in `AndroidVulnerabilityCatalog.java`.
2. Write `<name>.js`, using the rules above.
3. Run the probe lint: `python3 -m unittest discover web/tests -p "test_dynamic_probes.py"`. It
   checks the manifest, the rule and control ids, the JavaScript syntax (when node is installed),
   and the hashes.
4. Test it on a device with a real session before relying on it.

Changing a probe changes its hash. Existing sessions keep the hash they were created with, and the
runner will refuse a session whose recorded hash no longer matches the code.
