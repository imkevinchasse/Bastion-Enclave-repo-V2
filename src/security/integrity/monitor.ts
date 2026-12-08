/**
 * BASTION ENCLAVE V6 :: RUNTIME INTEGRITY MONITOR
 *
 * Security Boundary Disclosure:
 * In-page JavaScript integrity checks are a best-effort warning and detection layer.
 * They CANNOT protect against an attacker who already controls same-origin JavaScript
 * (XSS) or a privileged browser extension before Bastion initializes.
 * Primary XSS defenses must be enforced via strict CSP, Trusted Types, zero external
 * script execution, and zero raw HTML injection.
 */

export interface IntegrityReport {
  compromised: boolean;
  shouldBlockSensitiveOps: boolean;
  issues: string[];
  warnings: string[];
}

const NODE_BASELINE_CRYPTO =
  typeof document === "undefined" && typeof globalThis.crypto !== "undefined"
    ? {
        getRandomValues: globalThis.crypto.getRandomValues,
        encrypt: globalThis.crypto.subtle?.encrypt,
        decrypt: globalThis.crypto.subtle?.decrypt,
      }
    : null;

export class SecurityService {
  private static isNativeFunction(
    fn: unknown,
    baselineFn?: unknown
  ): boolean {
    if (typeof fn !== "function") return false;
    try {
      const str = Function.prototype.toString.call(fn);
      if (str.includes("[native code]")) {
        return true;
      }
      // Node.js WebCrypto methods are JavaScript wrappers around internal C++ bindings;
      // detect tampering by verifying reference identity against module-load Node WebCrypto.
      if (typeof document === "undefined" && baselineFn && fn === baselineFn) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  private static isEmbeddedPreviewHarnessScript(src: string): boolean {
    if (typeof window === "undefined" || !src) return false;
    try {
      if (window.self === window.top) return false;
      const host = window.location.hostname;
      const isPreviewHost =
        host.endsWith(".run.app") || host === "localhost" || host === "127.0.0.1";
      if (!isPreviewHost) return false;
      const parsed = new URL(src);
      return (
        parsed.protocol === "https:" &&
        parsed.pathname.includes("/html2canvas-pro@") &&
        parsed.pathname.endsWith("/html2canvas-pro.min.js")
      );
    } catch {
      return false;
    }
  }

  static checkIntegrity(): IntegrityReport {
    const issues: string[] = [];
    const warnings: string[] = [];

    const cryptoObj = globalThis.crypto;
    if (
      !cryptoObj ||
      !this.isNativeFunction(
        cryptoObj.getRandomValues,
        NODE_BASELINE_CRYPTO?.getRandomValues
      )
    ) {
      issues.push("CRITICAL: crypto.getRandomValues is missing or has been monkey-patched.");
    }
    if (
      !cryptoObj?.subtle ||
      !this.isNativeFunction(cryptoObj.subtle.encrypt, NODE_BASELINE_CRYPTO?.encrypt)
    ) {
      issues.push("CRITICAL: crypto.subtle.encrypt is missing or has been modified.");
    }
    if (
      !cryptoObj?.subtle ||
      !this.isNativeFunction(cryptoObj.subtle.decrypt, NODE_BASELINE_CRYPTO?.decrypt)
    ) {
      issues.push("CRITICAL: crypto.subtle.decrypt is missing or has been modified.");
    }

    if (typeof document !== "undefined") {
      const scripts = document.getElementsByTagName("script");
      for (let i = 0; i < scripts.length; i++) {
        const src = scripts[i].src || "";
        if (src.startsWith("chrome-extension://") || src.startsWith("moz-extension://")) {
          warnings.push(`Extension script detected in DOM: ${src}`);
        } else if (
          src &&
          !src.startsWith(window.location.origin) &&
          !src.startsWith("/") &&
          !this.isEmbeddedPreviewHarnessScript(src)
        ) {
          issues.push(`External third-party script detected in DOM: ${src}`);
        }
      }
    }

    return {
      compromised: issues.length > 0 || warnings.length > 0,
      shouldBlockSensitiveOps: issues.length > 0,
      issues: [...issues, ...warnings],
      warnings,
    };
  }

  static startWatchdog(onAlert: (issue: string) => void): MutationObserver | null {
    if (typeof MutationObserver === "undefined" || typeof document === "undefined") {
      return null;
    }

    const observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        mutation.addedNodes.forEach((node) => {
          if (node.nodeName === "SCRIPT") {
            const script = node as HTMLScriptElement;
            const src = script.src || "";
            if (
              src.startsWith("chrome-extension://") ||
              src.startsWith("moz-extension://") ||
              (src &&
                !src.startsWith(window.location.origin) &&
                !src.startsWith("/") &&
                !this.isEmbeddedPreviewHarnessScript(src))
            ) {
              onAlert(`Unauthorized runtime script injection detected: ${src}`);
            }
          }
        });
      }
    });

    if (document.head) observer.observe(document.head, { childList: true });
    if (document.body) observer.observe(document.body, { childList: true });
    return observer;
  }
}
