const fs = require("node:fs");
const path = require("node:path");
const esbuild = require("esbuild");

function build(host) {
  if (
    !host ||
    host.length > 253 ||
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host) ||
    /\.(localhost|local)$/.test(host)
  )
    throw Error("Expected a lower-case DNS hostname without scheme or port");
  const home = "https://" + host;
  const outdir = path.join(__dirname, "dist-hosted", host);
  esbuild.buildSync({
    absWorkingDir: __dirname,
    entryPoints: ["src/worker.ts", "src/popup.ts"],
    bundle: true,
    outdir,
    define: { NEXUS_HOME: JSON.stringify(home) },
  });
  const manifest = {
    ...require("./manifest.json"),
    host_permissions: [home + "/*"],
  };
  fs.writeFileSync(
    path.join(outdir, "manifest.json"),
    JSON.stringify(manifest, null, 2),
  );
  for (const file of [
    "popup.html",
    "popup.css",
    ...Object.values(require("./manifest.json").icons),
  ])
    fs.copyFileSync(path.join(__dirname, file), path.join(outdir, file));
  return outdir;
}
if (require.main === module) console.log(build(process.argv[2]));
module.exports = build;
