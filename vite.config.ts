import { defineConfig } from "vite";

// `npm run tauri dev` picks a free port and passes it here.
const port = Number(process.env.SUNGRAZER_DEV_PORT ?? 1420);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error(`Invalid SUNGRAZER_DEV_PORT: ${process.env.SUNGRAZER_DEV_PORT}`);
}

export default defineConfig({
  server: {
    host: "127.0.0.1",
    port,
    strictPort: true,
  },
});
