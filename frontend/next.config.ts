import type { NextConfig } from "next";

// F5_OFFLINE=1 builds a static copy of the toolkit into out/ (npm run build:offline), for networks
// with no internet access. LabForge needs the backend and is left out of that copy's use.
const offline = process.env.F5_OFFLINE === "1";

const nextConfig: NextConfig = {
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
