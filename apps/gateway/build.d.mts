import type { BuildOptions, Plugin } from 'esbuild';

export function loaderScript(source: string): string;
export function secondLookRuntime(): Plugin;
export function bundleOptions(entry: string, outfile: string): BuildOptions;
