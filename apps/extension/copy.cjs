for (const file of ["manifest.json", "popup.html", "popup.css"])
  require("node:fs").copyFileSync(file, "dist/" + file);
