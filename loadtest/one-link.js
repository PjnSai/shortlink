// 200 redirects to one new link. Run it once with CACHE_ENABLED=false and
// once with the cache on, and compare shortlink_db_link_lookups_total on
// /metrics after each run.
import http from 'k6/http';
import { check } from 'k6';

const base = __ENV.BASE_URL || 'http://127.0.0.1:8530';

export const options = {
  scenarios: {
    one_link: {
      executor: 'shared-iterations',
      vus: 10,
      iterations: 200,
      maxDuration: '1m',
    },
  },
  thresholds: {
    checks: ['rate==1'],
    http_req_failed: ['rate==0'],
  },
};

export function setup() {
  const res = http.post(
    `${base}/api/v1/links`,
    JSON.stringify({ url: 'https://example.com/k6' }),
    { headers: { 'Content-Type': 'application/json' } },
  );
  if (res.status !== 201) {
    throw new Error(`creating the test link failed with ${res.status}`);
  }
  return { code: res.json('code') };
}

export default function (data) {
  // Don't follow the redirect: only our server is being measured.
  const res = http.get(`${base}/${data.code}`, { redirects: 0 });
  check(res, { 'is 302': (r) => r.status === 302 });
}
