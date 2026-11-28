// GitHub, ORCID and the tool registry, as far as the Worker talks to them.
//
// handle(method, url, headers, body) answers {status, body} for a request to one of the
// mock hosts and null for any other address, so a harness can refuse stray requests.

export const HOSTS = {
  github: "http://github.mock",
  githubApi: "http://api.github.mock",
  orcid: "http://orcid.mock",
  registry: "http://registry.mock",
};

export const SECRETS = { github: "github-client-secret", orcid: "orcid-client-secret" };

/** The repository whose releases carry the tools' bundles. */
export const REPO = "example-org/tool-registry";

export function createMock() {
  let serial = 0;
  const githubCodes = new Map();   // code -> {id, login}
  const githubTokens = new Map();  // access token -> {id, login}
  const orcidCodes = new Map();    // code -> {orcid, name}
  const mock = {
    calls: [],
    tools: ["alpha-tool", "beta-tool"],
    registryStatus: 200,
    // The registry's releases, newest first, and how GitHub answers for them.
    releases: [],
    releasesStatus: 200,
    // false: GitHub refuses the sign-in app's credentials on its API (401).
    appCredentialsAccepted: true,

    /** The code GitHub would send to the callback once this account agrees. */
    githubCode(account) {
      const code = `gh-code-${++serial}`;
      githubCodes.set(code, account);
      return code;
    },

    /** The code ORCID would send to the callback once this person agrees. */
    orcidCode(record) {
      const code = `orcid-code-${++serial}`;
      orcidCodes.set(code, record);
      return code;
    },

    async handle(method, url, headers, body) {
      const { origin, pathname } = new URL(url);
      if (!Object.values(HOSTS).includes(origin)) return null;
      mock.calls.push({ method, url, headers, body });

      if (origin === HOSTS.registry) {
        if (mock.registryStatus !== 200) return { status: mock.registryStatus, body: { message: "unavailable" } };
        return { status: 200, body: { schema: 3, tools: mock.tools.map((id) => ({ id })) } };
      }

      if (origin === HOSTS.github && method === "POST" && pathname === "/login/oauth/access_token") {
        const sent = JSON.parse(body);
        if (sent.client_id !== "github-client-id" || sent.client_secret !== SECRETS.github) {
          return { status: 200, body: { error: "incorrect_client_credentials" } };
        }
        const account = githubCodes.get(sent.code);
        if (!account || !String(sent.redirect_uri).endsWith("/auth/github/callback")) {
          return { status: 200, body: { error: "bad_verification_code" } };
        }
        githubCodes.delete(sent.code);   // a code works once
        const token = `gho_${++serial}`;
        githubTokens.set(token, account);
        return { status: 200, body: { access_token: token, token_type: "bearer", scope: "" } };
      }

      if (origin === HOSTS.githubApi && method === "GET" && pathname === `/repos/${REPO}/releases`) {
        const basic = `Basic ${btoa(`github-client-id:${SECRETS.github}`)}`;
        if (headers.authorization && (headers.authorization !== basic || !mock.appCredentialsAccepted)) {
          return { status: 401, body: { message: "Bad credentials" } };
        }
        if (mock.releasesStatus !== 200) return { status: mock.releasesStatus, body: { message: "unavailable" } };
        const query = new URL(url).searchParams;
        const perPage = Number(query.get("per_page")) || 30;
        const page = Number(query.get("page")) || 1;
        return { status: 200, body: mock.releases.slice((page - 1) * perPage, page * perPage) };
      }

      if (origin === HOSTS.githubApi && method === "GET" && pathname === "/user") {
        const account = githubTokens.get(String(headers.authorization || "").replace(/^Bearer /, ""));
        if (!account) return { status: 401, body: { message: "Bad credentials" } };
        return { status: 200, body: { id: account.id, login: account.login, name: "not read" } };
      }

      if (origin === HOSTS.orcid && method === "POST" && pathname === "/oauth/token") {
        const sent = new URLSearchParams(body);
        if (sent.get("client_id") !== "APP-ORCIDCLIENTID" || sent.get("client_secret") !== SECRETS.orcid) {
          return { status: 401, body: { error: "invalid_client" } };
        }
        const record = orcidCodes.get(sent.get("code"));
        if (!record || sent.get("grant_type") !== "authorization_code" || !String(sent.get("redirect_uri")).endsWith("/auth/orcid/callback")) {
          return { status: 400, body: { error: "invalid_grant" } };
        }
        orcidCodes.delete(sent.get("code"));
        return {
          status: 200,
          body: { access_token: `orcid-${++serial}`, token_type: "bearer", expires_in: 631138518, scope: "/authenticate", name: record.name, orcid: record.orcid },
        };
      }

      return { status: 404, body: { message: "not mocked" } };
    },
  };
  return mock;
}
