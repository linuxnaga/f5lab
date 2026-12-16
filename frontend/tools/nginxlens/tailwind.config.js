// Same theme that page.html hands to the Tailwind CDN build, with system fonts as fallback.
module.exports = {
  content: [__dirname + '/page.html'],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      colors: { slate: { 850: '#151e2e', 925: '#0d131f', 950: '#090d16' } },
    },
  },
};
