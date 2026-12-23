import http from "k6/http";
import { check, sleep } from "k6";
import { Rate } from "k6/metrics";

const BASE_URL = __ENV.BASE_URL || "http://127.0.0.1:8000";
const errorRate = new Rate("lab_errors");

export const options = {
  vus: Number(__ENV.K6_VUS || 5),
  duration: __ENV.K6_DURATION || "30s",
  thresholds: {
    http_req_failed: ["rate<0.05"],
    http_req_duration: ["p(95)<800"],
    lab_errors: ["rate<0.05"],
  },
};

function jsonHeaders(token) {
  const headers = { "Content-Type": "application/json" };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export function setup() {
  const health = http.get(`${BASE_URL}/health`);
  check(health, { "health is ok": (res) => res.status === 200 });

  const seed = http.post(`${BASE_URL}/api/v1/admin/seed`, null, {
    headers: jsonHeaders(),
  });
  if (seed.status === 401) {
    const adminLogin = http.post(
      `${BASE_URL}/api/v1/auth/login`,
      JSON.stringify({ username: "admin.demo", password: "AdminDemo!2026" }),
      { headers: jsonHeaders() }
    );
    const adminToken = adminLogin.json("access_token");
    http.post(`${BASE_URL}/api/v1/admin/seed`, null, {
      headers: jsonHeaders(adminToken),
    });
  }

  const consumerLogin = http.post(
    `${BASE_URL}/api/v1/auth/login`,
    JSON.stringify({ username: "consumer.demo", password: "ConsumerDemo!2026" }),
    { headers: jsonHeaders() }
  );
  const lenderLogin = http.post(
    `${BASE_URL}/api/v1/auth/login`,
    JSON.stringify({ username: "lender.demo", password: "LenderDemo!2026" }),
    { headers: jsonHeaders() }
  );

  return {
    consumerToken: consumerLogin.json("access_token"),
    lenderToken: lenderLogin.json("access_token"),
    consumerId: consumerLogin.json("consumer_id"),
  };
}

export default function (data) {
  const report = http.get(`${BASE_URL}/api/v1/reports/me`, {
    headers: jsonHeaders(data.consumerToken),
  });
  const reportOk = check(report, {
    "consumer report 200": (res) => res.status === 200,
    "score in range": (res) => {
      const score = res.json("score.score");
      return score >= 300 && score <= 850;
    },
  });
  errorRate.add(!reportOk);

  const score = http.get(`${BASE_URL}/api/v1/scores/me`, {
    headers: jsonHeaders(data.consumerToken),
  });
  errorRate.add(
    !check(score, {
      "score endpoint 200": (res) => res.status === 200,
    })
  );

  const lenderReport = http.post(`${BASE_URL}/api/v1/reports/${data.consumerId}/pull`, null, {
    headers: jsonHeaders(data.lenderToken),
  });
  errorRate.add(
    !check(lenderReport, {
      "lender report pull 200": (res) => res.status === 200,
    })
  );

  const dispute = http.post(
    `${BASE_URL}/api/v1/disputes`,
    JSON.stringify({
      tradeline_id: report.json("tradelines.0.id"),
      reason: "k6 synthetic dispute for load verification of the bureau lab.",
    }),
    { headers: jsonHeaders(data.consumerToken) }
  );
  errorRate.add(
    !check(dispute, {
      "dispute accepted": (res) => res.status === 200,
    })
  );

  const status = http.get(`${BASE_URL}/api/v1/lab/status`);
  errorRate.add(
    !check(status, {
      "lab status 200": (res) => res.status === 200,
    })
  );

  sleep(1);
}
