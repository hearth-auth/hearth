const path = require("node:path");

/** @type {import('next').NextConfig} */
module.exports = {
  // The SDK is a `file:` dependency outside this folder. Drop this line when
  // you install @hearth-auth/sdk from npm.
  turbopack: { root: path.join(__dirname, "../..") },
};
