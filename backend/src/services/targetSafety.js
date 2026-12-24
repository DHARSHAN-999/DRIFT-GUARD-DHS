import dns from "node:dns/promises";
import net from "node:net";
import { AppError } from "../utils/errors.js";

function isPrivateIPv4(ip) {
  const p = ip.split(".").map(Number);
  return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
    (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) || p[0] >= 224;
}
function isPrivateIPv6(ip) {
  const s = ip.toLowerCase();
  return s === "::1" || s === "::" || s.startsWith("fc") || s.startsWith("fd") ||
    s.startsWith("fe80:") || s.startsWith("ff");
}
export async function validatePublicHost(input) {
  let url;
  try { url = new URL(input.includes("://") ? input : `https://${input}`); }
  catch { throw new AppError("Enter a valid hostname, for example https://example.com", 400); }
  if (!["http:", "https:"].includes(url.protocol)) throw new AppError("Only HTTP and HTTPS targets are supported.", 400);
  if (url.username || url.password || url.port && !["80","443"].includes(url.port)) {
    throw new AppError("Credentials and non-standard ports are not allowed.", 400);
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    throw new AppError("Private or local targets are not allowed.", 400);
  }
  if (net.isIP(host)) {
    if ((net.isIPv4(host) && isPrivateIPv4(host)) || (net.isIPv6(host) && isPrivateIPv6(host)))
      throw new AppError("Private IP targets are not allowed.", 400);
  } else {
    if (!host.includes(".") || host.length > 253) throw new AppError("Enter a fully qualified public hostname.", 400);
    let addresses;
    try { addresses = await dns.lookup(host, { all: true, verbatim: true }); }
    catch { throw new AppError("The hostname could not be resolved in DNS.", 400); }
    if (!addresses.length || addresses.some(a =>
      (net.isIPv4(a.address) && isPrivateIPv4(a.address)) ||
      (net.isIPv6(a.address) && isPrivateIPv6(a.address)))) {
      throw new AppError("The hostname resolves to a private or reserved address and was blocked.", 400);
    }
  }
  url.hash = "";
  return url;
}
