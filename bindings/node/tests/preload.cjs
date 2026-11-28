"use strict";

// Loaded with --require into the programs that the tests start: makes the
// package at RUSTLEAKS_PRELOAD_PACKAGE use the addon at
// RUSTLEAKS_PRELOAD_ADDON, through the loader's internal test hook. The
// package itself reads neither variable. Workers inherit --require and the
// environment, so this runs in each Worker too.

const fs = require("node:fs");
const path = require("node:path");

const directory = process.env.RUSTLEAKS_PRELOAD_PACKAGE;
const addon = process.env.RUSTLEAKS_PRELOAD_ADDON;
if (directory && addon) {
  // The real path, as require resolves "rustleaks" through node_modules.
  require(path.join(fs.realpathSync(directory), "loader.js"))._useAddonForTests(require(addon));
}
