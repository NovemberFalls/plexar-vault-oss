import { defineConfig } from "vite";

export default defineConfig({
  clearScreen: false,
  // Tauri rebuilds the Rust side itself; watching its target dir makes vite crash on locked .exe files.
  server: { port: 1420, strictPort: true, watch: { ignored: ["**/src-tauri/**"] } },
  build: { target: "es2022" },
});
