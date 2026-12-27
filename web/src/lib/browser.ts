// Order matters: Edge and Opera also claim to be Chrome, and Chrome also
// claims to be Safari.
const browsers: Array<[RegExp, string]> = [
  [/\bEdg(?:e|A|iOS)?\/\d/, "Edge"],
  [/\b(?:OPR|OPiOS)\/\d/, "Opera"],
  [/\bSamsungBrowser\/\d/, "Samsung Internet"],
  [/\b(?:Firefox|FxiOS)\/\d/, "Firefox"],
  [/(?:\b|Headless)(?:Chrome|CriOS)\/\d/, "Chrome"],
  [/\bVersion\/[\d.]+.*\bSafari\/\d/, "Safari"],
];

const systems: Array<[RegExp, string]> = [
  [/\biPhone\b/, "iPhone"],
  [/\biPad\b/, "iPad"],
  [/\bAndroid\b/, "Android"],
  [/\bWindows NT\b/, "Windows"],
  [/\bMac OS X\b/, "macOS"],
  [/\bCrOS\b/, "ChromeOS"],
  [/\bLinux\b/, "Linux"],
];

/**
 * A short name such as "Chrome on macOS" for a User-Agent header. Anything it
 * does not recognise, such as a script or a CLI, is returned unchanged.
 */
export function describeBrowser(userAgent: string | null | undefined) {
  if (!userAgent) return "Unknown browser";
  const name = (list: Array<[RegExp, string]>) =>
    list.find(([pattern]) => pattern.test(userAgent))?.[1];
  const browser = name(browsers);
  if (!browser) return userAgent;
  const system = name(systems);
  return system ? `${browser} on ${system}` : browser;
}
