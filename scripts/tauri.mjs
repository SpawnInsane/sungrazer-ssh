#!/usr/bin/env node
// Runs the Tauri CLI, giving `tauri dev` a free loopback port when the default
// 1420 is already taken (for example by a leftover server in another worktree).
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import net from "node:net";

const DEFAULT_DEV_PORT = 1420;
const tauriCli = createRequire(import.meta.url).resolve("@tauri-apps/cli/tauri.js");

function parsePort(value) {
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`SUNGRAZER_DEV_PORT must be a port number between 1 and 65535, got "${value}"`);
  }
  return port;
}

function isPortFree(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.once("error", () => resolve(false));
    server.listen({ host: "127.0.0.1", port, exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function pickDevPort() {
  if (process.env.SUNGRAZER_DEV_PORT) {
    const port = parsePort(process.env.SUNGRAZER_DEV_PORT);
    if (!(await isPortFree(port))) {
      throw new Error(`SUNGRAZER_DEV_PORT=${port} is already in use on 127.0.0.1`);
    }
    return port;
  }
  for (let port = DEFAULT_DEV_PORT; port <= 65535; port++) {
    if (await isPortFree(port)) return port;
  }
  throw new Error("No free loopback port is available for the dev server");
}

const args = process.argv.slice(2);
let env = process.env;

try {
  if (args[0] === "dev") {
    const port = await pickDevPort();
    env = { ...process.env, SUNGRAZER_DEV_PORT: String(port) };
    if (port !== DEFAULT_DEV_PORT) {
      console.log(`Port ${DEFAULT_DEV_PORT} is in use; starting the dev server on 127.0.0.1:${port}.`);
    }
    args.splice(1, 0, "--config", JSON.stringify({ build: { devUrl: `http://127.0.0.1:${port}` } }));
  }
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

const child = spawn(process.execPath, [tauriCli, ...args], { stdio: "inherit", env });
child.on("error", (error) => {
  console.error(error.message);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  process.exit(signal ? 1 : (code ?? 1));
});
