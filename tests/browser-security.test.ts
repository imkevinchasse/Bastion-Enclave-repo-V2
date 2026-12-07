import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), relPath), "utf8");
}

describe("9. Browser Hardening, Zero-Egress & Static Security Assertions", () => {
  it("contains zero forbidden external CDNs, trackers, QR APIs, JSONP, or cloud AI SDKs", () => {
    const inspectedFiles = [
      "package.json",
      "index.tsx",
      "index.html",
      "vercel.json",
      "components/NewsFeed.tsx",
      "components/NewsPage.tsx",
      "components/DocumentsPage.tsx",
      "components/RecoverySetup.tsx",
      "services/llmService.ts",
    ];

    const forbiddenPatterns = [
      "api.qrserver.com",
      "picsum.photos",
      "blogspot.com",
      "cdn.jsdelivr.net",
      "esm.sh",
      "fonts.googleapis.com",
      "fonts.gstatic.com",
      "@google/genai",
    ];

    for (const file of inspectedFiles) {
      const contents = readRepoFile(file);
      for (const pattern of forbiddenPatterns) {
        expect(contents.includes(pattern), `${file} must not contain ${pattern}`).toBe(false);
      }
    }
  });

  it("removes permissive default Trusted Types policy and innerHTML DOM sinks", () => {
    const indexTsx = readRepoFile("index.tsx");
    expect(indexTsx).not.toContain("createPolicy('default'");
    expect(indexTsx).not.toContain('createPolicy("default"');

    const newsFeed = readRepoFile("components/NewsFeed.tsx");
    expect(newsFeed).not.toContain(".innerHTML");
    expect(newsFeed).not.toContain("createElement('script')");
    expect(newsFeed).not.toContain('createElement("script")');
  });

  it("enforces strict CSP directives in vercel.json", () => {
    const vercel = readRepoFile("vercel.json");
    expect(vercel).toContain("default-src 'self'");
    expect(vercel).toContain("object-src 'none'");
    expect(vercel).toContain("base-uri 'self'");
    expect(vercel).toContain("form-action 'self'");
    expect(vercel).toContain("frame-ancestors 'none'");
  });
});
