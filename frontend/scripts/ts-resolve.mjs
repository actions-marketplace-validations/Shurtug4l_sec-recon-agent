// Gives Node the bundler's resolution for imports made from src/: the "@/"
// alias and extensionless relative paths (.ts, then .tsx, then the path as
// written). Imported for its side effect by the contract tests whose module
// under test has value imports. Static imports are linked before any module
// runs, so such a test loads its module with a dynamic import, after this one.

import { existsSync } from "node:fs";
import { registerHooks } from "node:module";

const SRC = new URL("../src/", import.meta.url).href;

registerHooks({
  resolve(specifier, context, nextResolve) {
    const fromSrc = context.parentURL?.startsWith(SRC) && specifier.startsWith(".");
    if (!specifier.startsWith("@/") && !fromSrc) return nextResolve(specifier, context);
    const base = fromSrc ? new URL(specifier, context.parentURL).href : SRC + specifier.slice(2);
    const url = [`${base}.ts`, `${base}.tsx`, base].find((candidate) => existsSync(new URL(candidate)));
    return nextResolve(url ?? specifier, context);
  },
});
