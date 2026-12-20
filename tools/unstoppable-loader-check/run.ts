// Runs Unstoppable Code's own plugin-reading code against an AI4 plugin folder.
//
// Usage: npx tsx run.ts <plugin folder> <path to plugin-interop/src in a checkout of
//        unstoppableweb/unstoppable-code>
//
// It reads files and prints JSON. It writes nothing and contacts nothing. None of
// Unstoppable's code is copied into this repository: it is imported from the
// checkout you point at. See README.md beside this file.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [pluginArg, interopArg] = process.argv.slice(2);
if (!pluginArg || !interopArg) {
  console.error('usage: npx tsx run.ts <plugin folder> <plugin-interop/src folder>');
  process.exit(2);
}
const root = resolve(pluginArg);
const interop = resolve(interopArg);
const load = (name: string) => import(pathToFileURL(join(interop, name)).href);

const files = new Map<string, string>();
const walk = (dir: string) => {
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) {
      if (name !== '__pycache__') walk(full);
    } else {
      files.set(relative(root, full).split('\\').join('/'), readFileSync(full, 'utf8'));
    }
  }
};
walk(root);

async function main(): Promise<void> {
  const manifest = JSON.parse(readFileSync(join(root, '.claude-plugin/plugin.json'), 'utf8'));
  const { buildPluginMemberInventory } = await load('inventory.ts');
  const { projectClaudePluginForCodex } = await load('projection.ts');

  const inventory = buildPluginMemberInventory({ files, manifest });
  const codex = projectClaudePluginForCodex({
    pluginName: manifest.name, category: 'security', manifest, rawManifest: manifest, files,
    includeMcpServers: true,
  });
  const codexFiles = [...codex.files.keys()].sort();
  const codexManifest = JSON.parse(String(codex.files.get('.codex-plugin/plugin.json') ?? '{}'));
  const codexMcp = JSON.parse(String(codex.files.get('.mcp.json') ?? '{}'));
  const serverArgs: string[] = codexMcp?.mcpServers?.['ai4-names']?.args ?? [];
  const serverArg: string = serverArgs[serverArgs.length - 1] ?? '';   // the script path comes last
  const serverPath = serverArg.replace(/^\.\//, '');

  console.log(JSON.stringify({
    sourceFiles: files.size,
    inventory: {
      skills: inventory.skills.map((s: { name: string }) => s.name),
      mcpServers: inventory.mcpServers,
      hooks: inventory.hooks.length, commands: inventory.commands.length, agents: inventory.agents.length,
    },
    codex: {
      warnings: codex.warnings,
      displayName: codexManifest?.interface?.displayName ?? codexManifest?.displayName ?? null,
      files: codexFiles,
      mcp: codexMcp,
      toolServerCarried: serverPath !== '' && codex.files.has(serverPath),
      verifierFilesCarried: codexFiles.filter((f) => f.includes('/gate_verify/')).length,
    },
  }, null, 1));
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
