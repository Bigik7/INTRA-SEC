// Server-side bridge: FastAPI asks this process who the signed-in viewer is.
// Imports the generated helper; never send the token or claims to callers.
import { getIdentity } from "./identity.js";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const raw = Buffer.concat(chunks).toString("utf8").trim() || "{}";

let input;
try {
  input = JSON.parse(raw);
} catch {
  process.stdout.write(JSON.stringify({ verified: false, reason: "malformed_token" }));
  process.exit(0);
}

const headers = input && typeof input.headers === "object" && input.headers ? input.headers : {};
const identity = await getIdentity({ headers });

if (!identity.verified) {
  process.stdout.write(JSON.stringify({ verified: false, reason: identity.reason || "missing_header" }));
  process.exit(0);
}

process.stdout.write(
  JSON.stringify({
    verified: true,
    name: identity.name || "",
    email: identity.email || "",
    kind: identity.kind || "person",
    simulated: Boolean(identity.simulated),
    appVisibility: identity.appVisibility || "",
    teamRole: identity.teamRole || "",
  }),
);
