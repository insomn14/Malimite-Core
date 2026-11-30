// Frida 17 no longer bundles the Java bridge. This entry exposes it as a global so the probes can use `Java`.
import Java from "frida-java-bridge";
globalThis.Java = Java;
