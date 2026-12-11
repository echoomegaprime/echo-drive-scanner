/**
 * Labels for a public file record.
 *
 * The API sends display_path and omits path and parent_dir. These helpers
 * never read the removed fields, so a missing raw path cannot render as
 * the string "undefined".
 */

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function fileDisplayPath(file) {
  if (!file || typeof file.display_path !== "string") return "";
  return file.display_path;
}

function fileLocationLabel(file) {
  const parts = fileDisplayPath(file).split("/").filter((part) => part.length > 0);
  if (parts.length < 2) return "";
  return parts.slice(0, -1).join("/");
}

function fileIdentityCells(file) {
  const display = escapeHtml(fileDisplayPath(file));
  const name = escapeHtml(file && typeof file.filename === "string" ? file.filename : "");
  const location = escapeHtml(fileLocationLabel(file));
  return {
    name_html: `<td title="${display}">${name}</td>`,
    location_html: `<td title="${display}">${location}</td>`,
    detail_html: `<h3>${name}</h3><p style="color:var(--text-secondary);font-size:12px">${display}</p>`,
  };
}

const driveScanFileLabels = { fileIdentityCells };
globalThis.driveScanFileLabels = driveScanFileLabels;
if (typeof module !== "undefined" && module.exports) {
  module.exports = driveScanFileLabels;
}
