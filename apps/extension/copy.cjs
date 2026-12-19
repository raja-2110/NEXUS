for (const file of [
  "manifest.json",
  "popup.html",
  "popup.css",
  ...Object.values(require("./manifest.json").icons),
])
  require("node:fs").copyFileSync(file, "dist/" + file);
