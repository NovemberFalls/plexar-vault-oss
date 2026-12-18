// Gives `env` from cloudflare:test the Worker's bindings.
type WorkerEnv = import("../src/index").Env;
declare namespace Cloudflare {
  interface Env extends WorkerEnv {
    TEST_MIGRATIONS: import("cloudflare:test").D1Migration[];
  }
}
