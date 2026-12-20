import type { NextConfig } from "next";

// F5_OFFLINE=1 builds a static copy of the toolkit into out/ (npm run build:offline), for networks
// with no internet access. LabForge needs the backend and is left out of that copy's use.
const offline = process.env.F5_OFFLINE === "1";

// F5_STANDALONE=1 gathers what the server needs into .next/standalone, for the container (frontend/Dockerfile).
const standalone = process.env.F5_STANDALONE === "1";

// The hosted demo (npm run pages:build) lives under a path, such as /f5lab on GitHub Pages, and has no backend.
const basePath = process.env.F5_BASE_PATH || "";

const nextConfig: NextConfig = {
  ...(basePath ? { basePath } : {}),
  env: { NEXT_PUBLIC_BASE_PATH: basePath, NEXT_PUBLIC_DEMO: process.env.F5_DEMO === "1" ? "1" : "" },
  ...(standalone ? { output: "standalone" as const } : {}),
  ...(offline ? { output: "export" as const, distDir: ".next-offline", trailingSlash: true, images: { unoptimized: true } } : {}),
  // A static export cannot use these yet, so the offline build leaves them off.
  cacheComponents: !offline,
  partialPrefetching: !offline,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
