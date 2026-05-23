import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}"
  ],
  theme: {
    extend: {
      colors: {
        ink: "#171717",
        paper: "#f7f7f2",
        panel: "#ffffff",
        line: "#d9ded2",
        teal: "#005f73",
        ember: "#d62828",
        amber: "#f77f00",
        leaf: "#2a9d8f",
        violet: "#5a3e85"
      },
      boxShadow: {
        panel: "0 18px 45px rgba(23, 23, 23, 0.08)"
      }
    }
  },
  plugins: []
};

export default config;

