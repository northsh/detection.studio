/**
 * Importing a `.py` file yields its contents as a string. The text loader is
 * configured in build.ts (bundler) and bunfig.toml (bun test).
 */
declare module "*.py" {
    const source: string;
    export default source;
}
