// Where this copy is served from. Both are fixed when it is built (next.config.ts).
export const BASE_PATH = process.env.NEXT_PUBLIC_BASE_PATH || "";
/** The hosted demo: the browser tools only, with no backend behind it. */
export const DEMO = process.env.NEXT_PUBLIC_DEMO === "1";
export const REPO = "https://github.com/linuxnaga/f5lab";
