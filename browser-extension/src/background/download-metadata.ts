export function getDownloadExtension(filename: string): string {
  const basename = filename.split(/[\\/]/).pop() || "";
  const dot = basename.lastIndexOf(".");
  if (dot <= 0 || dot === basename.length - 1) return "";
  const extension = basename.slice(dot + 1).toLowerCase();
  return /^[a-z0-9]{1,20}$/.test(extension) ? extension : "";
}
