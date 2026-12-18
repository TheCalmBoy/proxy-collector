const REPO = "TheCalmBoy/proxy-collector";

async function beat(env) {
  const eventType = env.UPDATE_EVENT || "update-now";
  const res = await fetch(`https://api.github.com/repos/${REPO}/dispatches`, {
    method: "POST",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${env.GITHUB_TOKEN}`,
      "content-type": "application/json",
      "user-agent": "proxy-pipeline-heartbeat (Cloudflare Worker)",
    },
    body: JSON.stringify({ event_type: eventType }),
  });
  if (res.status === 204) {
    console.log(`dispatched ${eventType}`);
  } else {
    const detail = (await res.text()).split("\n")[0].slice(0, 200);
    console.error(`dispatch failed: HTTP ${res.status} ${detail}`);
  }
  return res.status;
}

export default {
  async scheduled(event, env, _ctx) {
    const scheduledTime = event?.scheduledTime;
    if (typeof scheduledTime === "number" && new Date(scheduledTime).getUTCMinutes() >= 30) {
      console.log("skipping half-hour beat; pipeline runs hourly to stay inside the Workers free request budget");
      return;
    }
    await beat(env);
  },

  async fetch(request, env) {
    if (request.method !== "POST") {
      return new Response("method not allowed\n", { status: 405, headers: { allow: "POST" } });
    }
    const manualToken = env.MANUAL_TRIGGER_TOKEN;
    if (!manualToken || request.headers.get("authorization") !== `Bearer ${manualToken}`) {
      return new Response("not found\n", { status: 404 });
    }
    const status = await beat(env);
    return new Response(
      status === 204 ? "beat sent\n" : `dispatch failed: HTTP ${status}\n`,
      { status: status === 204 ? 202 : 502 },
    );
  },
};
