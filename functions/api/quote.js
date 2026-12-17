
const ALLOWED_ORIGINS = new Set([
  "https://brj-website-aas.pages.dev"
]);

function respond(success, message, status = 200, extra = {}) {
  return new Response(
    JSON.stringify({ success, message, ...extra }),
    {
      status,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
      }
    }
  );
}

export async function onRequestPost(context) {
  const { request, env } = context;

  try {
    const origin = request.headers.get("Origin");

    if (!ALLOWED_ORIGINS.has(origin)) {
      return respond(false, "Request not allowed", 403);
    }

    if (
      !env.TURNSTILE_SECRET_KEY ||
      !env.BRJ_API_SECRET ||
      !env.BRJ_APPS_SCRIPT_URL
    ) {
      return respond(false, "Service unavailable", 503);
    }

    const contentType =
      request.headers.get("Content-Type") || "";

    if (!contentType.includes("application/json")) {
      return respond(false, "Invalid request format", 415);
    }

    const raw = await request.text();

    if (raw.length > 16000) {
      return respond(false, "Request too large", 413);
    }

    let data;

    try {
      data = JSON.parse(raw);
    } catch {
      return respond(false, "Invalid request", 400);
    }

    if (!data || typeof data !== "object") {
      return respond(false, "Invalid request", 400);
    }

    const limits = {
      fullName: 120,
      companyName: 160,
      email: 254,
      phone: 40,
      facilityAddress: 300,
      facilityType: 100,
      squareFootage: 40,
      cleaningFrequency: 100,
      requirements: 3000,
      requestId: 80
    };

    const lead = {};

    for (const [field, limit] of Object.entries(limits)) {
      const value = data[field] ?? "";

      if (
        typeof value !== "string" ||
        value.length > limit
      ) {
        return respond(false, "Invalid form field", 400);
      }

      lead[field] = value.trim();
    }

    const required = [
      "fullName",
      "companyName",
      "email",
      "phone",
      "facilityAddress",
      "requestId"
    ];

    for (const field of required) {
      if (!lead[field]) {
        return respond(false, "Complete all required fields", 400);
      }
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(lead.email)) {
      return respond(false, "Invalid email address", 400);
    }

    if (!/^[0-9a-f-]{36}$/i.test(lead.requestId)) {
      return respond(false, "Invalid request ID", 400);
    }

    const token = data.turnstileToken;

    if (
      typeof token !== "string" ||
      !token ||
      token.length > 2048
    ) {
      return respond(false, "Security verification required", 400);
    }

    const verification = new URLSearchParams();

    verification.set("secret", env.TURNSTILE_SECRET_KEY);
    verification.set("response", token);

    const ip = request.headers.get("CF-Connecting-IP");

    if (ip) {
      verification.set("remoteip", ip);
    }

    const turnstileResponse = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        body: verification,
        signal: AbortSignal.timeout(10000)
      }
    );

    if (!turnstileResponse.ok) {
      return respond(false, "Security service unavailable", 503);
    }

    const verificationResult =
      await turnstileResponse.json();

    if (
      !verificationResult.success ||
      verificationResult.hostname !== new URL(origin).hostname ||
      verificationResult.action !== "quote_request"
    ) {
      return respond(false, "Security verification failed", 403);
    }

    const backendResponse = await fetch(
      env.BRJ_APPS_SCRIPT_URL,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          apiSecret: env.BRJ_API_SECRET,
          lead
        }),
        redirect: "follow",
        signal: AbortSignal.timeout(25000)
      }
    );

    if (!backendResponse.ok) {
      return respond(false, "Inquiry service unavailable", 502);
    }

    const result = await backendResponse.json();

    if (result.success !== true || !result.leadId) {
      return respond(false, "Unable to save inquiry", 502);
    }

    return respond(
      true,
      "Your inquiry has been received.",
      200,
      { leadId: result.leadId }
    );

  } catch {
    return respond(
      false,
      "Unable to process your inquiry. Please try again.",
      503
    );
  }
}

export function onRequestGet() {
  return respond(false, "Method not allowed", 405);
}
