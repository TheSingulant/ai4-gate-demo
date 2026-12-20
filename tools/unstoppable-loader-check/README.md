# Check an AI4 plugin against Unstoppable Code's own loader

Unstoppable Code is open source under the MIT license (Copyright 2026
Unstoppable Domains Inc.). This check runs their plugin-reading code against
our plugin, so "loads in Unstoppable Code" rests on their parser and not on
a reading of their source.

No code of theirs is copied into this repository. `run.ts` imports it from a
scratch folder you create.

## Steps

Checked with Node v22.23.4 and v24.22.1, tsx 4.23.15, js-yaml 4.3.2, against
their commit `ec57f3c5d90326251b776f8dcec5dd4305890026`.

```
git clone https://github.com/unstoppableweb/unstoppable-code /tmp/unstoppable-code
git -C /tmp/unstoppable-code checkout ec57f3c5d90326251b776f8dcec5dd4305890026

mkdir /tmp/loader-check && cd /tmp/loader-check
npm init -y
npm install --ignore-scripts tsx@4.23.15 js-yaml@4.3.2
cp -r /tmp/unstoppable-code/clients/desktop/packages/plugin-interop/src ./interop-src
cp <this repository>/tools/unstoppable-loader-check/run.ts .

npx tsx run.ts <this repository>/plugins/ai4-names ./interop-src
```

Their source must sit beside the scratch `node_modules`, as above, so that
its own import of `js-yaml` resolves.

## What to expect

The output should equal `expected-output.json` in this folder:

- `inventory`: 1 skill, 1 tool server of type `command`, no hooks, commands
  or agents.
- `codex.warnings`: empty.
- `codex.toolServerCarried`: true, and `codex.verifierFilesCarried`: 6.
- `codex.displayName`: "Ai4 Names" (their title-casing).

## What this does not show

It runs their parser and their Codex converter. It does not install the
plugin in the app, start the tool server there, or exercise any trust
prompt.
