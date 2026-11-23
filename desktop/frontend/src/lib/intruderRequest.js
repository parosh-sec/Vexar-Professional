// Resolve a single connection authority from the request headers. Keep the
// original spelling and any explicit port when handing the request to Go.
export function resolveIntruderRequest(template, marker) {
  const lines = template.split(/\r?\n/);
  const match = /^(\S+[ \t]+)(\S+)([ \t]+HTTP\/\d(?:\.\d)?[ \t]*)$/.exec(lines[0]);
  if (!match) return { error: "Enter a valid HTTP request line." };

  const hosts = [];
  for (const line of lines.slice(1)) {
    if (!line) break;
    const header = /^host:(.*)$/i.exec(line);
    if (header) hosts.push(header[1].trim());
  }
  if (hosts.length !== 1 || !hosts[0]) return { error: "Enter exactly one Host header." };

  const host = hosts[0];
  const activeMarker = marker === "§" && !template.includes(marker) ? "FUZZ" : marker;
  if (activeMarker && host.includes(activeMarker)) return { error: "Enter a fixed Host without payload markers." };
  const authority = /^(\[[0-9a-f:.]+\]|[\p{L}\p{N}._-]+)(?::([0-9]+))?$/iu.exec(host);
  if (!authority || (authority[2] && (Number(authority[2]) < 1 || Number(authority[2]) > 65535))) {
    return { error: "Enter a valid Host, including the port if required." };
  }
  try {
    new URL("http://" + host);
  } catch {
    return { error: "Enter a valid Host, including the port if required." };
  }

  // Convert absolute-form to origin-form without changing the path or query.
  // The Host header and the selected scheme then control the connection.
  const target = match[2];
  const absolute = /^https?:\/\/([^/?#]+)([/?][^#]*)?$/i.exec(target);
  if (absolute) {
    if (activeMarker && absolute[1].includes(activeMarker)) return { error: "Enter a fixed host in the request URL." };
    const path = absolute[2] || "/";
    const rest = template.slice(lines[0].length);
    const origin = path.startsWith("?") ? "/" + path : path;
    return { host, raw: match[1] + origin + match[3] + rest };
  }
  if (!target.startsWith("/") && target !== "*") return { error: "Use an HTTP path or an HTTP/HTTPS URL in the request line." };
  return { host, raw: template };
}
