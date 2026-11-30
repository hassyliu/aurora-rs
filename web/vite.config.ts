import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// 开发时把 /api 代理到本地 Rust 后端；构建产物输出到 dist，由后端 rust-embed 嵌入二进制
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    proxy: { "/api": { target: process.env.AURORA_API ?? "http://127.0.0.1:8000", changeOrigin: true } },
  },
  // emptyOutDir 会删掉 dist/.gitkeep，构建后由 postbuild 补回
  build: { outDir: "dist", emptyOutDir: true, chunkSizeWarningLimit: 900 },
});
