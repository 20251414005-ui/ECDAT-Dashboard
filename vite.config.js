import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  // Must match your repo name exactly (case-sensitive) for GitHub Pages
  // project sites, since the site is served at <username>.github.io/ECDAT/
  // rather than from the domain root.
  base: "/ECDAT/",
});
