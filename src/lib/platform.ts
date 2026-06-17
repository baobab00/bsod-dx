// OS guard. bsod-dx is Windows-only (v1). Non-Windows hosts get a clean,
// explicit refusal rather than a crash or a confusing PowerShell error.
export const isWindows = process.platform === "win32";

export interface UnsupportedResult {
  os_supported: false;
  platform: string;
  message: string;
}

/**
 * Returns a structured "not supported" payload for non-Windows platforms,
 * or `null` when the platform is Windows (proceed normally).
 */
export function platformGuard(): UnsupportedResult | null {
  if (isWindows) return null;
  return {
    os_supported: false,
    platform: process.platform,
    message:
      "bsod-dx only supports Windows (win32). Crash/WHEA/minidump evidence is " +
      "specific to the Windows kernel and event log and cannot be collected on " +
      `this platform (${process.platform}).`,
  };
}
