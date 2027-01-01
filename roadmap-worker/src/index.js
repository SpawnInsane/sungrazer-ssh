import { handleFetch, refreshFromGitHub } from "./app.js";

export default {
  async fetch(request, env) {
    return handleFetch(request, env);
  },
  async scheduled(_event, env) {
    await refreshFromGitHub(env);
  },
};
