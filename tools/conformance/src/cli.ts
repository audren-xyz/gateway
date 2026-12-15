#!/usr/bin/env node
import { runGatewayConformance } from "./index.js";

const args = process.argv.slice(2);
const requireReady = args.includes("--require-ready");
const url = args.find((a) => !a.startsWith("-"));
if (!url) {
  console.error("Usage: audren-gateway-conformance [--require-ready] <https://gateway-url>");
  process.exit(1);
}
const report = await runGatewayConformance(url, { requireReady });
console.log(JSON.stringify(report, null, 2));
if (report.failed > 0) process.exit(1);
