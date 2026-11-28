"use strict";

// A program that the npm consumer test runs from a project whose platform
// package is missing or is for another system. Loading the package must
// work, and createEngine must reject. It prints the error as JSON.

const rustleaks = require("rustleaks");

rustleaks.createEngine().then(
  async (engine) => {
    await engine.close();
    console.error("createEngine resolved without the platform package");
    process.exitCode = 1;
  },
  (error) => {
    console.log(
      JSON.stringify({
        code: error.code,
        isRustleaksError: rustleaks.isRustleaksError(error),
        kind: error.kind,
        message: error.message,
        name: error.name,
      }),
    );
  },
);
