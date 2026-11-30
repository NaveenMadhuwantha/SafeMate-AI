/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        obsidian: "#070B14",
        panel: "#0D1424",
      },
      boxShadow: {
        glass: "0 12px 40px -12px rgba(0, 0, 0, 0.65)",
        glowCyan: "0 0 28px -6px rgba(34, 211, 238, 0.35)",
        glowEmerald: "0 0 28px -6px rgba(16, 185, 129, 0.35)",
      },
    },
  },
  plugins: [],
};

