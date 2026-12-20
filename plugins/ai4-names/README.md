# AI4 Names (plugin)

Private preview. Stage 1 of the AI4 plugin: offline checks only.

A plugin in the Claude Code plugin format. It works in Claude Code, and in
apps that load that format, including Unstoppable Code. It gives an agent
five tools and one skill for checking AI4 signed records and `.ai4` name
control.

## What it does

| Tool | What it checks |
| --- | --- |
| `check_statement` | A ten-line control statement: what it binds and whether it is inside its window |
| `check_manifest` | A control manifest for a name, and which statement it points at |
| `verify_record` | A signed AI4 record against a referee key you supply |
| `verify_name_control` | That a record, its manifest and its statement agree |
| `verify_presence` | A referee's one-minute answer to a challenge you chose, for your own audience |

## What it does not do

- It reads no chain, resolves no name, opens no network connection and
  writes no file. It cannot tell whether a record is really on a name. Every
  name control result includes the step the reader must do themselves.
- It asks no referee for a decision. Checking an agent's actions before they
  run is stage 2 and is not in this plugin.
- Nothing it returns is permission to act.

## Requirements

The server is started with `python3 -B`, so Python writes no `__pycache__`
folder into the place the plugin is installed.

- Python 3.11 or later, started as `python3`.
- The `cryptography` package: `python3 -m pip install cryptography`.

On Windows, `python3` may not start Python. Edit `.mcp.json` to use `python`
or the full path to your interpreter.

## Install

From this repository, while it is private, your GitHub access must be able
to read it.

```
/plugin marketplace add TheSingulant/ai4-gate-demo
/plugin install ai4-names@ai4
```

In Unstoppable Code, add the same repository as a plugin marketplace and
install `ai4-names` from it.

To try it from a checkout without installing:

```
claude --plugin-dir ./plugins/ai4-names
```

## Checked against Unstoppable Code's own loader

Unstoppable Code is open source (MIT, Copyright 2026 Unstoppable Domains
Inc., `https://github.com/unstoppableweb/unstoppable-code`). Its package
`clients/desktop/packages/plugin-interop` holds the code the app uses to read
a Claude-format plugin. That code, at their commit
`ec57f3c5d90326251b776f8dcec5dd4305890026`, was run directly against this
plugin folder on 2026-11-17, by the author and again by the reviewer:

- `buildPluginMemberInventory` finds 1 skill (`ai4-names`) and 1 tool server
  (`ai4-names`, type `command`, `python3`), and no hooks, commands or agents.
- `projectClaudePluginForCodex`, their conversion for Codex, produces a
  plugin with the skill and the tool server and no warnings. The tool server
  and all six verifier files are carried into the converted plugin.
- Their converter shows the plugin's name as "Ai4 Names". That is their
  title-casing of `ai4-names`; `displayName` in `plugin.json` is "AI4 Names".

Why the server lives under `assets/`: their converter copies only a few
folders of a plugin (`references/`, `assets/`, `hooks/` and some named
files). With the server in a top-level `server/` folder the converted Codex
plugin had a tool server entry pointing at a file that was not there. Under
`assets/server/` it is carried.

This shows their parser and converter read the plugin as intended. It is
not a test of the installed app: starting the tool server there, and any
trust prompt, are still untested.

To repeat it, see `tools/unstoppable-loader-check/README.md`. No code of
theirs is copied into this repository.

## The verifier inside

`assets/server/gate_verify/` is a copy of five files from `src/gate_verify/`, the
independent verifier. A plugin is copied to a cache when installed, so it
cannot import from the rest of the repository. A test keeps the copies
identical to the originals. Change the originals, then copy.
