import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "test",
  testMatch: "*.spec.ts",
  fullyParallel: true,
  use: { browserName: "chromium", trace: "retain-on-failure",
    ...(process.env.INTERCOM_TEST_CHROME ? {channel:"chrome"} : {}),
    launchOptions:{args:["--host-resolver-rules=MAP intercom.test 127.0.0.1"]},
  },
  projects:[
    { name:"chromium" },
  ],
});
