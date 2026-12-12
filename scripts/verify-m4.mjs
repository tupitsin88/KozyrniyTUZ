import { randomBytes } from "node:crypto";

const base = new URL(process.env.M4_BASE_URL ?? "http://127.0.0.1:18080");
const rootLogin = process.env.BOOTSTRAP_SUPERUSER_LOGIN;
const rootPassword = process.env.BOOTSTRAP_SUPERUSER_PASSWORD;

function check(condition, message) {
  if (!condition) throw new Error(message);
}

check(base.protocol === "http:" && base.hostname === "127.0.0.1" && base.href === base.origin + "/",
  "M4_BASE_URL must be the origin of a disposable loopback HTTP stand");
check(rootLogin && rootPassword, "Set the bootstrap login and password for the test stand");

const publicResponses = [];
const authenticatedResponses = [];

async function request(actor, method, path, expected, body) {
  const headers = new Headers();
  if (method !== "GET") headers.set("Origin", base.origin);
  if (actor.cookie) headers.set("Cookie", actor.cookie);
  if (actor.csrf && method !== "GET") headers.set("X-CSRF-Token", actor.csrf);
  if (body !== undefined) headers.set("Content-Type", "application/json");

  const response = await fetch(new URL(path, base), {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  const route = path.replace(/[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}/gi, "{id}");
  check(response.status === expected, `${actor.role}: ${method} ${route}: got ${response.status}, expected ${expected}`);

  const contentType = response.headers.get("content-type");
  let data;
  if (contentType?.startsWith("application/json") && response.status !== 204) {
    data = await response.json();
  } else {
    await response.body?.cancel();
  }
  const record = { actor: actor.role, method, route, status: response.status };
  if (method === "GET" && path.startsWith("/api/")) {
    check(contentType?.startsWith("application/json"), `${route}: response must be JSON`);
    check(response.headers.get("cache-control") === "no-store", `${route}: missing no-store`);
    check(response.headers.get("x-content-type-options") === "nosniff", `${route}: missing nosniff`);
    record.content_type = contentType;
    record.cache_control = "no-store";
    record.content_type_options = "nosniff";
  }

  (actor === anonymous ? publicResponses : authenticatedResponses).push(record);
  return { headers: response.headers, data, record };
}

async function authenticate(role, path, expected, login, password) {
  const actor = { role };
  const { data, headers, record } = await request(actor, "POST", path, expected, { login, password });
  const cookies = headers.getSetCookie();
  check(cookies.length === 1 && data?.authenticated === true && data.csrf_token, `${role}: missing session`);
  const [cookie, ...attributes] = cookies[0].split(";").map(value => value.trim());
  check(attributes.includes("HttpOnly") && attributes.includes("SameSite=Lax"),
    `${role}: missing cookie attributes`);
  record.cookie_attributes = attributes.filter(value => ["HttpOnly", "SameSite=Lax", "Secure"].includes(value));
  return { role, cookie, csrf: data.csrf_token };
}

const anonymous = { role: "anonymous" };
const { headers: home, record: homeRecord } = await request(anonymous, "GET", "/", 200);
const csp = home.get("content-security-policy");
check(home.get("content-type")?.startsWith("text/html") && csp?.includes("frame-ancestors 'none'")
  && home.get("x-content-type-options") === "nosniff" && home.get("referrer-policy") === "no-referrer",
"public page: missing content type or protection header");
Object.assign(homeRecord, {
  content_type: home.get("content-type"),
  content_security_policy: csp,
  content_type_options: "nosniff",
  referrer_policy: "no-referrer",
});
const { data: health } = await request(anonymous, "GET", "/healthz", 200);
check(health?.status === "ok" && health.service === "club-membership", "unexpected health response");
await request(anonymous, "GET", "/api/clubs", 200);
await request(anonymous, "GET", "/api/applications", 401);

const suffix = randomBytes(6).toString("hex");
const password = randomBytes(24).toString("hex");
const adminA = await authenticate("club A administrator", "/api/register", 201, `m4a${suffix}`, password);
const adminB = await authenticate("club B administrator", "/api/register", 201, `m4b${suffix}`, password);
const applicant = await authenticate("applicant", "/api/register", 201, `m4user${suffix}`, password);
const root = await authenticate("SuperUser", "/api/login", 200, rootLogin, rootPassword);

const { data: clubA } = await request(adminA, "POST", "/api/clubs", 201, {
  name: `M4 A ${suffix}`, description: "Test club A",
});
const { data: clubB } = await request(adminB, "POST", "/api/clubs", 201, {
  name: `M4 B ${suffix}`, description: "Test club B",
});
const { data: adminAProfile } = await request(adminA, "GET", "/api/profile", 200);
const { data: adminBProfile } = await request(adminB, "GET", "/api/profile", 200);
const { data: rootProfile } = await request(root, "GET", "/api/profile", 200);
const { data: applicantProfile } = await request(applicant, "GET", "/api/profile", 200);
check(adminAProfile.global_role === "User" && adminAProfile.administrator_club_ids.includes(clubA.id),
  "club A administrator role missing");
check(adminBProfile.global_role === "User" && adminBProfile.administrator_club_ids.includes(clubB.id)
  && !adminBProfile.administrator_club_ids.includes(clubA.id), "club B administrator scope is incorrect");
check(rootProfile.global_role === "SuperUser" && applicantProfile.global_role === "User", "unexpected global roles");

const applicationText = `M4 private fixture ${suffix}`;
const { data: application } = await request(applicant, "POST", "/api/applications", 201, {
  club_id: clubA.id, text: applicationText,
});
const applicationPath = `/api/applications/${application.id}`;
const { data: ownApplication } = await request(applicant, "GET", applicationPath, 200);
const { data: adminApplication } = await request(adminA, "GET", applicationPath, 200);
check(ownApplication.text === applicationText && adminApplication.text === applicationText, "application text missing");
for (const actor of [adminB, root]) {
  const { data } = await request(actor, "GET", applicationPath, 404);
  check(data.error === "not found" && Object.keys(data).length === 1, "application denial exposed extra data");
}

const membersA = `/api/clubs/${clubA.id}/members`;
const membersB = `/api/clubs/${clubB.id}/members`;
const memberA = `${membersA}/${applicantProfile.id}`;
const memberB = `${membersB}/${applicantProfile.id}`;
const { data: rosterDenial } = await request(adminB, "GET", membersA, 404);
check(rosterDenial.error === "not found" && Object.keys(rosterDenial).length === 1, "denied roster exposed extra data");
await request(adminB, "PUT", memberA, 403);
const { data: membersAfterDenial } = await request(adminA, "GET", membersA, 200);
check(!membersAfterDenial.some(member => member.user_id === applicantProfile.id), "denied request added a member");
await request(adminA, "PUT", memberA, 204);
await request(adminB, "PUT", memberB, 204);
const { data: addedMembers } = await request(adminA, "GET", membersA, 200);
check(addedMembers.some(member => member.user_id === applicantProfile.id), "club A member was not added");
await request(adminA, "DELETE", memberA, 204);
const { data: remainingA } = await request(adminA, "GET", membersA, 200);
const { data: remainingB } = await request(adminB, "GET", membersB, 200);
check(!remainingA.some(member => member.user_id === applicantProfile.id)
  && remainingB.some(member => member.user_id === applicantProfile.id), "removal crossed club boundary");
await request(adminA, "PUT", memberA, 204);

async function createMaterial(admin, club, label) {
  const content = `M4 test material ${label} ${suffix}`;
  const { data } = await request(admin, "POST", `/api/clubs/${club.id}/materials`, 201, { content });
  check(data.club_id === club.id && data.content === content, `unexpected material in club ${label}`);
  return { id: data.id, clubID: club.id, label, content };
}

async function readAsApplicant(material, phase, expected) {
  const { data, record } = await request(applicant, "GET", `/api/materials/${material.id}`, expected);
  if (expected === 200) {
    check(data.id === material.id && data.club_id === material.clubID && data.content === material.content,
      `unexpected material returned for club ${material.label}`);
  } else {
    check(data.error === "not found" && Object.keys(data).length === 1, "material denial exposed extra data");
  }
  Object.assign(record, { club: material.label, phase, session: "applicant-1" });
}

const materialA = await createMaterial(adminA, clubA, "A");
const materialB = await createMaterial(adminB, clubB, "B");
await readAsApplicant(materialA, "before_archive", 200);
await readAsApplicant(materialB, "before_archive", 200);
await request(root, "DELETE", `/api/clubs/${clubA.id}`, 204);
await readAsApplicant(materialA, "after_archive", 404);
await readAsApplicant(materialB, "after_archive", 200);
await request(adminA, "GET", applicationPath, 404);
await request(adminA, "GET", membersA, 404);
await request(adminA, "DELETE", memberA, 409);
const { data: savedApplication } = await request(applicant, "GET", applicationPath, 200);
check(savedApplication.text === applicationText && savedApplication.status === "pending", "archive changed the owner's application");

console.log(JSON.stringify({
  origin: base.origin,
  checked_at: new Date().toISOString(),
  public_responses: publicResponses,
  authenticated_responses: authenticatedResponses,
  observed: {
    club_administrator_role_verified: true,
    unrelated_actor_received_only_generic_error: true,
    denied_membership_change_left_roster_unchanged_for_applicant: true,
    member_removed_only_from_selected_club: true,
    saved_application_still_readable_by_owner: true,
  },
}, null, 2));
