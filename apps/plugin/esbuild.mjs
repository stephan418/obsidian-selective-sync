import { build, context } from 'esbuild';

// Bundle for the Obsidian runtime: CommonJS (the host's require), ES2018
// (the minAppVersion baseline), `obsidian` external (provided by the host).
// serenity's browser build inlines its WASM, so one file is all that ships.

const options = {
  entryPoints: ['src/main.ts'],
  bundle: true,
  platform: 'browser',
  format: 'cjs',
  target: 'es2018',
  outfile: 'main.js',
  external: ['obsidian', 'http', 'https'], // §13.43: the desktop transport requires Node's own HTTP modules
  logLevel: 'info',
};

if (process.argv.includes('--watch')) {
  const ctx = await context({ ...options, sourcemap: 'inline' });
  await ctx.watch();
  console.log('esbuild: watching for changes…');
} else {
  await build({ ...options, sourcemap: false });
}
