import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// strictPort: the API only allows CORS from http://localhost:5173, so fail loudly
// instead of silently moving to another port.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});