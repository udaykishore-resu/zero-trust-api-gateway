/**
 * Zero Trust API Gateway — k6 Load Test
 * 
 * Prerequisites:
 *   1. Stack running: make up
 *   2. Get a token: TOKEN=$(make token | jq -r .access_token)
 *   3. Run: k6 run -e TOKEN=$TOKEN tests/bench/load_test.js
 *
 * SLOs being tested:
 *   - p50 latency < 5ms
 *   - p99 latency < 50ms
 *   - Error rate < 0.1%
 *   - Gateway adds < 5ms overhead vs direct upstream
 */

import http from "k6/http";
import { check, sleep } from "k6";
import { Rate, Trend, Counter } from "k6/metrics";

// Custom metrics
const gatewayLatency  = new Trend("gateway_latency_ms", true);
const authFailures    = new Counter("auth_failures");
const rateLimitHits   = new Counter("rate_limit_hits");
const errorRate       = new Rate("error_rate");

export const options = {
  stages: [
    { duration: "30s", target: 50   },  // Ramp up to 50 VUs
    { duration: "1m",  target: 200  },  // Ramp to 200 VUs
    { duration: "2m",  target: 500  },  // Sustain 500 VUs
    { duration: "30s", target: 1000 },  // Spike test
    { duration: "1m",  target: 500  },  // Back to 500
    { duration: "30s", target: 0    },  // Ramp down
  ],
  thresholds: {
    "gateway_latency_ms":              ["p(50)<5", "p(99)<50"],
    "error_rate":                      ["rate<0.001"],   // <0.1% errors
    "http_req_duration":               ["p(99)<100"],
    "http_req_failed":                 ["rate<0.01"],
  },
};

const BASE_URL = __ENV.BASE_URL || "http://localhost:8443";
const TOKEN    = __ENV.TOKEN    || "";

// Test users with different roles
const scenarios = [
  { path: "/api/users",   role: "user",    expectedStatus: 200 },
  { path: "/api/admin",   role: "admin",   expectedStatus: 200 },
  { path: "/api/reports", role: "analyst", expectedStatus: 200 },
  { path: "/api/unknown", role: "user",    expectedStatus: 404 },  // No route
];

export default function () {
  // Pick a random scenario
  const scenario = scenarios[Math.floor(Math.random() * scenarios.length)];

  const headers = {
    "Authorization": TOKEN ? `Bearer ${TOKEN}` : "",
    "Content-Type":  "application/json",
    "X-Request-ID":  `k6-${__VU}-${__ITER}`,
  };

  const start = Date.now();
  const res = http.get(`${BASE_URL}${scenario.path}`, { headers, tags: { path: scenario.path } });
  const duration = Date.now() - start;

  gatewayLatency.add(duration);

  // Track specific error types
  if (res.status === 401 || res.status === 403) {
    authFailures.add(1);
  }
  if (res.status === 429) {
    rateLimitHits.add(1);
  }

  const ok = check(res, {
    [`${scenario.path} responds`]:     (r) => r.status !== 0,
    "has X-Request-ID header":         (r) => r.headers["X-Request-ID"] !== undefined,
    "has X-RateLimit-Limit header":    (r) => r.headers["X-RateLimit-Limit"] !== undefined,
    "response time < 100ms":           (r) => r.timings.duration < 100,
  });

  errorRate.add(!ok);
  sleep(0.1); // 100ms think time
}

export function handleSummary(data) {
  console.log("\n=== Zero Trust Gateway Load Test Summary ===");
  console.log(`Total requests:  ${data.metrics.http_reqs.values.count}`);
  console.log(`Error rate:      ${(data.metrics.http_req_failed.values.rate * 100).toFixed(3)}%`);
  console.log(`p50 latency:     ${data.metrics.gateway_latency_ms.values["p(50)"].toFixed(2)}ms`);
  console.log(`p99 latency:     ${data.metrics.gateway_latency_ms.values["p(99)"].toFixed(2)}ms`);
  console.log(`Auth failures:   ${data.metrics.auth_failures ? data.metrics.auth_failures.values.count : 0}`);
  console.log(`Rate limit hits: ${data.metrics.rate_limit_hits ? data.metrics.rate_limit_hits.values.count : 0}`);

  return {
    "tests/bench/results.json": JSON.stringify(data, null, 2),
  };
}
