#if defined(WITH_POSTGRESQL) && defined(WITH_SSL)

#include "AuthServer.hpp"
#include "JwtBearerClient.hpp"
#include "LogGate.hpp"
#include "SecretFill.hpp"
#include "TokenRevocation.hpp"
#include "apostol/application.hpp"

#include "apostol/http_utils.hpp"
#include "apostol/jwt.hpp"
#include "apostol/logger.hpp"
#include "apostol/db_platform.hpp"
#include "apostol/pg_utils.hpp"

#include <cmath>
#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <utility>


namespace apostol
{

static std::string join_strings(const std::vector<std::string>& v, std::string_view sep)
{
    if (v.empty()) return {};
    std::string result = v[0];
    for (std::size_t i = 1; i < v.size(); ++i) {
        result += sep;
        result += v[i];
    }
    return result;
}

// Extract a JSON value as string regardless of its actual type (number → string).
static std::string json_string(const nlohmann::json& j, const char* key)
{
    auto it = j.find(key);
    if (it == j.end() || it->is_null())
        return {};
    if (it->is_string())
        return it->get<std::string>();
    return it->dump();   // number, bool, etc. → their textual representation
}

// A NUL byte cannot be passed on as text: PostgreSQL text and jsonb have no
// representation for it, and a statement carrying one fails in the database.
static bool has_nul(std::string_view s)
{
    return s.find('\0') != std::string_view::npos;
}

// True when any string of @p j, a value or a member name at any depth, holds
// a NUL byte.
static bool json_has_nul(const nlohmann::json& j)
{
    if (j.is_string())
        return has_nul(j.get_ref<const std::string&>());
    if (j.is_object()) {
        for (auto it = j.begin(); it != j.end(); ++it)
            if (has_nul(it.key()) || json_has_nul(it.value()))
                return true;
        return false;
    }
    if (j.is_array()) {
        for (const auto& item : j)
            if (json_has_nul(item))
                return true;
    }
    return false;
}

// Reads the request parameters of an OAuth 2.0 endpoint, which are strings
// (RFC 6749 Appendix A). An absent or null parameter reads as its default; a
// parameter of another type reads as its default too and is remembered in
// `bad`, so the handler answers invalid_request instead of letting
// json::value() throw — an exception out of a handler drops the connection
// unanswered. A body that is not an object has no parameters.
//
// A NUL byte anywhere in the parameters, read or not, makes them unusable as
// a whole: no OAuth 2.0 parameter may hold one (RFC 6749 Appendix A), and a
// handler may pass the whole body on (do_token sends it as jsonb).
struct StringParams
{
    explicit StringParams(const nlohmann::json& j) : json(j), nul(json_has_nul(j)) {}

    const nlohmann::json& json;
    const bool nul;
    std::string bad;

    std::string get(const char* key, const char* def = "")
    {
        if (!json.is_object())
            return def;
        auto it = json.find(key);
        if (it == json.end() || it->is_null())
            return def;
        if (it->is_string())
            return it->get<std::string>();
        if (bad.empty())
            bad = key;
        return def;
    }

    std::string message() const
    {
        if (!json.is_object())
            return "The request parameters must be an object.";
        if (nul)
            return "The request parameters must not contain a NUL byte.";
        return fmt::format("Parameter value {} must be a string.", bad);
    }

    /// True when the body was usable: an object without a NUL byte whose
    /// parameters read so far are strings.
    bool ok() const { return json.is_object() && !nul && bad.empty(); }
};

// Proof Key for Code Exchange (RFC 7636) on an authorization request. Returns
// an empty string when the pair is acceptable — both absent, or an S256
// challenge — and the reason for refusing it otherwise.
//
// S256 only. plain puts the verifier itself into the front channel, and a
// challenge without a method would be plain by default (§4.3). An S256
// challenge is BASE64URL(SHA256(code_verifier)) without padding, so it is
// always 43 characters of the base64url alphabet. The challenge is stored with
// the code; the code_verifier sent to /oauth2/token is compared with it by the
// database.
static std::string pkce_error(std::string_view challenge, std::string_view method)
{
    static constexpr std::string_view kBase64Url =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    if (challenge.empty() && method.empty())
        return {};
    if (challenge.empty())
        return "code_challenge_method requires code_challenge.";
    if (method != "S256")
        return "code_challenge_method must be S256.";
    if (challenge.size() != 43 || challenge.find_first_not_of(kBase64Url) != std::string_view::npos)
        return "code_challenge must be 43 base64url characters.";
    return {};
}

// Identifies this module in db.session.agent and the event log.
static constexpr const char* kUserAgent = "AuthServer/2.0";

// Recorded as db.session.host for the service session. Loopback: the grant is
// issued by this process against its own database, not on behalf of a client.
static constexpr const char* kServiceHost = "127.0.0.1";

// The tail of a LogGate line written on pass(): the count of lines held back
// since the previous one, or nothing when none was — the first line after a
// quiet interval has nothing to report.
static std::string held_back_note(std::uint64_t held_back)
{
    return held_back == 0 ? std::string()
                          : fmt::format("; {} more since the previous notice", held_back);
}

static constexpr auto kHeartbeatInterval = std::chrono::minutes(30);
static constexpr auto kRetryInterval     = std::chrono::seconds(5);

// Two independent limits on the outbound-provider login path.
//   2a — a per-request ceiling on the outbound HTTP call itself. Without it a
//        provider that accepts the connection and then never answers hangs the
//        sign-in with no bound at all; curl reports the timeout as on_error,
//        which already redirects to a login refusal.
//   2b — a backstop on the whole deferred response. It fires only if NO callback
//        arrives — for any reason, including ones CURLOPT_TIMEOUT cannot catch
//        (a transfer that never started, a framework bug) — and closes the
//        response as a refusal instead of leaving it for nginx to cut as a 504.
// The safety window is wider than two per-request budgets so a slow-but-working
// exchange (token → userinfo), or its own timeout turning into an on_error
// refusal, always resolves first. Both stay below nginx's proxy_read_timeout so
// the caller sees "sign-in failed", never a gateway error.
//
// This last ordering — 30 < 65 < proxy_read_timeout — is a coupling across two
// repositories with nothing to enforce it. The fronting proxy's
// proxy_read_timeout must stay above the safety window. Drop it to 60 — nginx's
// own default — and the 65s safety
// timer becomes unreachable: the gateway answers first, the "did not complete in
// time" message never appears, and the failure reverts to the traceless 504 that
// is hard to diagnose. Keep proxy_read_timeout above kDeferredSafetyWindow.
static constexpr long kFetchTimeoutMs      = 30000;                    // 2a
static constexpr auto kDeferredSafetyWindow = std::chrono::seconds(65); // 2b, < proxy_read_timeout

// How long a revocation waits for the database before it answers 503. The
// statements are an indexed lookup and a session close; what keeps them longer
// is a database that is not there — the pool holds the query until it is back,
// and with no deadline the client would hear nothing for as long as the outage
// lasts, or a proxy's gateway error instead of the 503 RFC 7009 §2.2.1 tells it
// to retry on. Below the fronting proxy's proxy_read_timeout, as the window above.
static constexpr auto kRevokeWindow = std::chrono::seconds(10);

static constexpr const char* kCookieAT  = "__Secure-AT";
static constexpr const char* kCookieRT  = "__Secure-RT";
static constexpr const char* kCookieSAT = "__Secure-SAT";
static constexpr const char* kCookieSRT = "__Secure-SRT";

// The session code itself. Unlike the tokens it carries no signature: whatever
// arrives under this name is taken as the caller's identity, so the __Host- prefix
// is load-bearing here too. It forbids a Domain attribute, which means a sibling
// subdomain — one that answers over http, or one whose https was taken — cannot
// plant a session for this host.
static constexpr const char* kCookieSID = "__Host-SID";

// Double-submit token for POST /oauth2/consent and /oauth2/deny. Written by the
// consent screen and echoed back in the form body; see from_consent_screen for why
// it exists and why Origin does not. The __Host- prefix is load-bearing: it forbids
// a Domain attribute, so only this exact host can set the cookie — a sibling
// subdomain cannot plant one.
static constexpr const char* kCookieConsentToken = "__Host-CT";

// CSRF state for the external sign-in (RFC 6749 §10.12). The login screen mints it,
// keeps it in this cookie, and passes the same value to the provider as ?state=; on
// return, do_get compares the two. Same double-submit as the consent token, and the
// __Host- prefix carries the same weight — but SameSite=Lax, not Strict: the return
// is a top-level navigation from the provider's origin, which a Strict cookie would
// not accompany. The login screen sets it (a browser lets script set a __Host-
// cookie as long as it is Secure and Path=/), so nothing here writes it.
static constexpr const char* kCookieOAuthState = "__Host-OAuthState";

// The application request behind an external sign-in, so that an error at the
// provider can be answered to the application. Written by the sign-in page, beside
// the state cookie, only when the application itself named the provider: the user
// then saw no form of ours to return to. Form-encoded: login (the state sent to
// the provider), client_id, redirect_uri, state (the application's own). Read and
// checked in provider_request(); erased on every verified return.
static constexpr const char* kCookieOAuthRequest = "__Host-OAuthRequest";

static constexpr int kCookieMaxAge      = 60 * 86400; // 60 days

// ─── Construction ────────────────────────────────────────────────────────────

AuthServer::AuthServer(Application& app)
    : pool_(app.db_pool())
    , fetch_(app.worker_loop())
    , loop_(app.worker_loop())
    , log_(app.logger())
    , providers_(app.providers())
    , sites_(app.sites())
    , enabled_(true)
    , next_heartbeat_(std::chrono::system_clock::now())
{
    // 2a — bound every outbound call (token exchange, userinfo). Default is 0,
    // i.e. no timeout, so a provider that stops responding would hang the sign-in
    // indefinitely. See kFetchTimeoutMs.
    fetch_.set_timeout(kFetchTimeoutMs);
    load_allowed_origins(providers_);

    // Default true: the behaviour of existing deployments. A deployment that
    // has moved its browsers off client_credentials turns it off.
    client_credentials_by_origin_ =
        app.config().get_bool("module.AuthServer.client_credentials_by_origin", true);

    load_jwt_bearer(app);
}

// ─── load_jwt_bearer ────────────────────────────────────────────────────────

/// A comma or an ASCII blank: what separates the entries of a list given as
/// one string (a value read from a file ends with a newline).
static bool is_list_separator(char c)
{
    return c == ',' || std::isspace(static_cast<unsigned char>(c));
}

/// The most of a value a log line carries; the rest is counted, not written.
static constexpr std::size_t kShownLimit = 256;

/// @p value for a log line: a byte outside printable ASCII as \xNN, so that a
/// value from the environment cannot break the line or forge another, and no
/// more than kShownLimit bytes of it, followed by the full length.
static std::string shown(std::string_view value)
{
    const auto head = value.substr(0, kShownLimit);
    std::string out;
    out.reserve(head.size() + 32);
    for (unsigned char c : head) {
        if (c >= 0x20 && c < 0x7f) out += static_cast<char>(c);
        else out += fmt::format("\\x{:02x}", c);
    }
    if (head.size() < value.size())
        out += fmt::format("... ({} bytes)", value.size());
    return out;
}

/// An endpoint address for a log line: the query, the fragment and any
/// user:password@ of the authority cut off, since a configured address may
/// carry a key there.
static std::string endpoint_shown(std::string_view uri)
{
    uri = uri.substr(0, uri.find_first_of("?#"));
    const auto scheme = uri.find("://");
    const auto start = scheme == std::string_view::npos ? 0 : scheme + 3;
    const auto path = uri.find('/', start);
    const auto at = uri.substr(0, path).rfind('@');
    if (at != std::string_view::npos && at >= start)
        return shown(uri.substr(0, start)) + shown(uri.substr(at + 1));
    return shown(uri);
}

/// What a nlohmann::json exception says about itself, for a log line: the kind
/// and the library's numeric id. what() is left out — a parse error quotes the
/// text it stopped at, and that text is whatever the other side sent.
static std::string json_failure(const nlohmann::json::exception& e)
{
    const char* kind = "other_error";
    if (dynamic_cast<const nlohmann::json::parse_error*>(&e))            kind = "parse_error";
    else if (dynamic_cast<const nlohmann::json::type_error*>(&e))        kind = "type_error";
    else if (dynamic_cast<const nlohmann::json::out_of_range*>(&e))      kind = "out_of_range";
    else if (dynamic_cast<const nlohmann::json::invalid_iterator*>(&e))  kind = "invalid_iterator";
    return fmt::format("{} {}", kind, e.id);
}

/// An exception for a log line: a JSON one by its kind and id (see
/// json_failure), any other by its text, through shown().
static std::string failure_shown(const std::exception& e)
{
    if (const auto* je = dynamic_cast<const nlohmann::json::exception*>(&e))
        return "json " + json_failure(*je);
    return shown(e.what());
}

/// Whether @p error is one of the codes RFC 6749 §5.2 gives a token endpoint.
/// Only such a code is passed on from a provider's refusal; anything else it
/// sends is its own text.
static bool is_token_error_code(std::string_view error)
{
    return error == "invalid_request" || error == "invalid_client"
        || error == "invalid_grant" || error == "unauthorized_client"
        || error == "unsupported_grant_type" || error == "invalid_scope";
}

/// error_description of a redirect whose cause is in the log.
static constexpr std::string_view kServerFailure =
    "The authorization server could not complete the request.";

void AuthServer::load_jwt_bearer(Application& app)
{
    // Default false: the grant turns a third party's assertion into a session,
    // so a deployment that needs it says so and names the clients that may.
    const bool on = app.config().get_bool("module.AuthServer.jwt_bearer", false);

    // An array of client_ids, taken as written; or one string split on commas
    // and blanks (newlines included) — the form a value taken from the
    // environment ("${JWT_BEARER_CLIENTS}") arrives in: substitution happens
    // inside strings only. The same reading as IpAllowList::configured.
    // Absent or null — no client.
    std::vector<std::string> list;
    if (const auto* cfg = app.module_config("AuthServer")) {
        if (auto it = cfg->find("jwt_bearer_clients"); it != cfg->end() && !it->is_null()) {
            const auto& node = *it;
            if (node.is_array()) {
                for (const auto& item : node) {
                    if (item.is_string() && !item.get_ref<const std::string&>().empty())
                        list.push_back(item.get<std::string>());
                    else
                        log_.warn("[AuthServer] jwt_bearer_clients: entry {} ignored "
                                  "(not a client_id)", shown(item.dump(-1, ' ', true,
                                  nlohmann::json::error_handler_t::replace)));
                }
            } else if (node.is_string()) {
                const auto& value = node.get_ref<const std::string&>();
                std::size_t i = 0;
                while (i < value.size()) {
                    while (i < value.size() && is_list_separator(value[i])) ++i;
                    const std::size_t from = i;
                    while (i < value.size() && !is_list_separator(value[i])) ++i;
                    if (i > from) list.emplace_back(value, from, i - from);
                }
            } else {
                log_.warn("[AuthServer] jwt_bearer_clients ignored (an array or a "
                          "string, got {})", node.type_name());
            }
        }
    }

    if (!on) {
        if (!list.empty())
            log_.info("[AuthServer] jwt_bearer_clients not checked: jwt_bearer is off");
        return;
    }

    // An entry that does not resolve to a client that can authenticate would
    // switch that client off without a word: say so now, not at the first
    // refusal. The values come from this configuration, not from a request.
    for (const auto& id : list) {
        const auto* client = providers_.find_default_by_client_id(id);
        if (client == nullptr)
            log_.warn("[AuthServer] jwt_bearer_clients: \"{}\" is not a client_id of "
                      "the default provider; it will be refused", shown(id));
        else if (client->external)
            log_.warn("[AuthServer] jwt_bearer_clients: \"{}\" is an external "
                      "application; it will be refused", shown(id));
        else if (client->client_secret.empty())
            log_.warn("[AuthServer] jwt_bearer_clients: \"{}\" has no client_secret "
                      "and cannot authenticate; it will be refused", shown(id));
    }

    if (list.empty()) {
        log_.warn("[AuthServer] jwt_bearer is on but jwt_bearer_clients names no "
                  "client: the JWT bearer grant stays off");
        return;
    }

    jwt_bearer_clients_ = std::move(list);
}

// ─── check_location ─────────────────────────────────────────────────────────

bool AuthServer::check_location(const HttpRequest& req) const
{
    return req.path.size() >= 8 && req.path.substr(0, 8) == "/oauth2/";
}

// ─── init_methods ───────────────────────────────────────────────────────────

void AuthServer::init_methods()
{
    add_method("GET",  [this](auto& req, auto& resp) { do_get(req, resp); });
    add_method("POST", [this](auto& req, auto& resp) { do_post(req, resp); });

    add_allowed_header("Authorization");
    load_allowed_origins(providers_);
}

// ─── heartbeat ──────────────────────────────────────────────────────────────

void AuthServer::on_stop()
{
    // Every client_credentials grant writes a row to db.session and nothing
    // collects them; leaving without this leaks one per worker per restart.
    // By token, not by session code. This pool's role is daemon, which reaches the
    // daemon schema and not api — closing by code answers "permission denied for
    // schema api", which is why these sessions used to survive every restart.
    db_platform::close_session(pool_, service_token_.token(), &log_, "[AuthServer]");
    service_token_.invalidate();
}

// ─── refresh_service_token ──────────────────────────────────────────────────
//
// Which credentials to use; db_platform::refresh_service_token issues the request.

void AuthServer::refresh_service_token()
{
    // Read the credentials now rather than at construction: providers are loaded by
    // the application, and a value cached once at start-up is a value that can be
    // cached before it exists.
    const auto* svc = providers_.find_default(SVC_APP);

    if (!svc) {
        // Only worth saying when something is due, or it repeats every beat.
        if (service_token_.needs_refresh()) {
            log_.error("[AuthServer] no \"{}\" client in conf/oauth2: /oauth2/identifier "
                       "will refuse unauthenticated callers", SVC_APP);
            service_token_.failed();
        }
        return;
    }

    // The scope is named rather than left to the server's default. They resolve to
    // the same set today, but a token's scope decides what it may reach.
    db_platform::refresh_service_token(pool_, service_token_, log_, "[AuthServer]",
                                       svc->client_id, svc->client_secret,
                                       join_strings(svc->scopes, " "),
                                       kUserAgent, kServiceHost);
}

void AuthServer::heartbeat(std::chrono::system_clock::time_point now)
{
    // Every beat: cheap when the token is still good, and the only thing that
    // keeps it available to do_identifier without blocking a request on a query.
    refresh_service_token();

    std::uint64_t held_back = 0;
    const auto gate_now = LogGate::clock::now();
    if (jwt_bearer_off_log_.flush(gate_now, held_back))
        log_.notice("[AuthServer] jwt-bearer refused: grant disabled "
                    "({} more since the previous notice)", held_back);

    if (jwt_bearer_unlisted_log_.flush(gate_now, held_back))
        log_.notice("[AuthServer] jwt-bearer refused: client not in jwt_bearer_clients "
                    "({} more since the previous notice)", held_back);

    if (now >= next_heartbeat_) {
        next_heartbeat_ = now + kHeartbeatInterval;
        check_providers();
        fetch_providers();
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

std::string AuthServer::extract_action(std::string_view path)
{
    // "/oauth2/<action>[/extra]" → "<action>"
    if (path.size() < 9 || path.substr(0, 8) != "/oauth2/")
        return {};
    auto rest = path.substr(8); // after "/oauth2/"
    auto slash = rest.find('/');
    return std::string(rest.substr(0, slash));
}

std::string AuthServer::extract_provider(std::string_view path)
{
    // "/oauth2/code/<provider>" → "<provider>"
    if (path.size() < 9)
        return {};
    auto rest = path.substr(8); // after "/oauth2/"
    auto slash = rest.find('/');
    if (slash == std::string_view::npos || slash + 1 >= rest.size())
        return {};
    return std::string(rest.substr(slash + 1));
}

void AuthServer::parse_string_list(std::string_view input,
                                   const std::vector<std::string>& allowed,
                                   std::vector<std::string>& valid,
                                   std::vector<std::string>& invalid)
{
    valid.clear();
    invalid.clear();

    if (input.empty())
        return;

    // Split on space, comma, or both
    std::string_view rest = input;
    while (!rest.empty()) {
        auto pos = rest.find_first_of(" ,");
        auto token = rest.substr(0, pos);
        if (!token.empty()) {
            bool found = false;
            for (const auto& a : allowed) {
                if (a == token) { found = true; break; }
            }
            if (found)
                valid.emplace_back(token);
            else
                invalid.emplace_back(token);
        }
        if (pos == std::string_view::npos) break;
        rest = rest.substr(pos + 1);
    }
}

// ─── OAuth2 error responses ─────────────────────────────────────────────────

void AuthServer::reply_oauth2_error(HttpResponse& resp, HttpStatus status,
                                    std::string_view error,
                                    std::string_view description)
{
    if (status == HttpStatus::unauthorized) {
        // RFC 6750 §3 defines three codes for this header — invalid_request,
        // invalid_token, insufficient_scope — and nothing else. The header used to
        // say access_denied whatever had happened, which is an RFC 6749 code from a
        // different vocabulary: a client that reads WWW-Authenticate to decide
        // whether to refresh finds a word it does not know and gives up.
        //
        // Anything outside that vocabulary becomes invalid_token, which is what a
        // 401 from a bearer-token endpoint means when it means anything.
        auto scheme_error = error;
        if (scheme_error != "invalid_request" && scheme_error != "insufficient_scope")
            scheme_error = "invalid_token";

        resp.set_header("WWW-Authenticate",
                        fmt::format("Bearer error=\"{}\", "
                                    "error_description=\"{}\"",
                                    json_escape(scheme_error),
                                    json_escape(description)));
    }

    resp.set_status(status)
        .set_body(fmt::format(R"({{"error":"{}","error_description":"{}"}})",
                              json_escape(error), json_escape(description)),
                  "application/json");
}

void AuthServer::reply_invalid_client(HttpResponse& resp, bool by_header,
                                      std::string_view description)
{
    if (by_header)
        resp.set_header("WWW-Authenticate", "Basic realm=\"oauth2\"");

    resp.set_status(HttpStatus::unauthorized)
        .set_body(fmt::format(R"({{"error":"invalid_client","error_description":"{}"}})",
                              json_escape(description)),
                  "application/json");
}

void AuthServer::redirect_error(HttpResponse& resp, std::string_view location,
                                int code, std::string_view error,
                                std::string_view message)
{
    if (location.empty()) {
        // No site config for this host — return JSON error instead of a relative
        // redirect that would loop back to the same handler.
        reply_oauth2_error(resp, error_code_to_status(code), error, message);
        return;
    }
    // Both values encoded, and error is the one that matters: it arrives from a
    // query parameter on /oauth2/code, from an external identity provider's JSON,
    // and from the database — three sources outside this process — and lands in a
    // Location header. Unencoded, a CR LF in it ended the header and let the caller
    // write further headers of its own onto this origin. libapostol now truncates
    // header values at the first control byte, so this is the second of two locks
    // on the same door; it is also simply how a query string is built.
    auto url = fmt::format("{}?code={}&error={}&error_description={}",
                           location, code, url_encode(error),
                           url_encode(message));
    redirect(resp, url);
}

void AuthServer::set_secure_cookies(HttpResponse& resp,
                                    std::string_view access_token,
                                    std::string_view refresh_token,
                                    std::string_view session,
                                    std::string_view domain)
{
    if (!access_token.empty())
        resp.set_cookie(kCookieAT, access_token, "/", kCookieMaxAge,
                        true, "None", true, domain);

    if (!refresh_token.empty())
        resp.set_cookie(kCookieRT, refresh_token, "/", kCookieMaxAge,
                        true, "None", true, domain);

    // Never with a domain, even when the tokens above take one: __Host- forbids the
    // attribute outright, and a browser drops the whole cookie if it appears.
    if (!session.empty())
        resp.set_cookie(kCookieSID, session, "/", kCookieMaxAge,
                        true, "Lax", true);
}

void AuthServer::set_service_cookies(HttpResponse& resp,
                                     std::string_view access_token,
                                     std::string_view refresh_token)
{
    if (!access_token.empty())
        resp.set_cookie(kCookieSAT, access_token, "/", kCookieMaxAge,
                        true, "None", true);

    if (!refresh_token.empty())
        resp.set_cookie(kCookieSRT, refresh_token, "/", kCookieMaxAge,
                        true, "None", true);
}

void AuthServer::clear_secure_cookies(HttpResponse& resp)
{
    // Every name set_secure_cookies and set_service_cookies write, with the same
    // path, Secure and SameSite, and no Domain: a browser erases a cookie only by a
    // Set-Cookie that matches it, and this module never issues one with a domain.
    resp.set_cookie(kCookieAT,  "", "/", -1, true, "None", true);
    resp.set_cookie(kCookieRT,  "", "/", -1, true, "None", true);
    resp.set_cookie(kCookieSAT, "", "/", -1, true, "None", true);
    resp.set_cookie(kCookieSRT, "", "/", -1, true, "None", true);
    resp.set_cookie(kCookieSID, "", "/", -1, true, "Lax",  true);
}

void AuthServer::clear_request_cookie(HttpResponse& resp)
{
    resp.set_cookie(kCookieOAuthRequest, "", "/", -1, true, "Lax", true);
}

// ─── JWT ────────────────────────────────────────────────────────────────────

std::string AuthServer::get_public_key(std::string_view kid,
                                       std::string_view provider) const
{
    // Only this provider's keys. The kid comes out of the token being checked,
    // and the token also names the audience that selected this provider — so
    // searching every cache would let a key published by one provider verify a
    // token claiming another's audience, which is the audience check undone.
    // With one asymmetric provider it never showed; the second one is where it
    // would have.
    auto cache = key_cache_.find(std::string(provider));
    if (cache == key_cache_.end() ||
        cache->second.status != ProviderKeyCache::Status::success)
        return {};

    auto it = cache->second.keys.find(std::string(kid));
    return it != cache->second.keys.end() ? it->second : std::string();
}

// ─── sign-in providers ──────────────────────────────────────────────────────

/// Whether @p app is a provider the sign-in screen offers: what GET
/// /oauth2/providers lists, and what `provider` of an authorization request may name.
static bool is_sign_in_provider(const OAuthApp& app)
{
    return app.external && app.name == WEB_APP;
}

/// The `provider` hint of an authorization request: the name of a listed sign-in
/// provider, compared exactly. Absent, repeated or naming anything else — empty.
/// A hint never fails the request: without one the user gets the ordinary form.
static std::string provider_hint(const HttpRequest& req, const OAuthProviders& providers)
{
    const std::string* hint = nullptr;
    for (const auto& [name, value] : req.params) {
        if (name != "provider")
            continue;
        if (hint != nullptr)
            return {};
        hint = &value;
    }

    if (hint == nullptr || hint->empty())
        return {};

    for (const auto& app : providers.apps()) {
        if (is_sign_in_provider(app) && app.provider == *hint)
            return *hint;
    }
    return {};
}

/// Whether @p redirect_uri is registered for @p app, compared exactly.
static bool is_registered_redirect_uri(const OAuthApp& app, std::string_view redirect_uri)
{
    return std::find(app.redirect_uris.begin(), app.redirect_uris.end(), redirect_uri)
           != app.redirect_uris.end();
}

namespace {

/// Where an error of an external sign-in is delivered: the application's
/// registered redirect_uri and the state it sent.
struct ProviderRequest
{
    std::string redirect_uri;
    std::string state;
};

} // namespace

/// Reads the kCookieOAuthRequest value @p cookie for the return whose verified
/// state is @p login. Empty unless the cookie belongs to this very sign-in and
/// names a client of the default provider with a redirect_uri registered for it;
/// a repeated field or a NUL byte makes the whole value unusable.
static std::optional<ProviderRequest> provider_request(std::string_view cookie,
                                                       std::string_view login,
                                                       const OAuthProviders& providers)
{
    std::map<std::string, std::string> fields;
    while (!cookie.empty()) {
        const auto part = cookie.substr(0, cookie.find('&'));
        cookie.remove_prefix(std::min(part.size() + 1, cookie.size()));
        if (part.empty())
            continue;

        const auto eq = part.find('=');
        auto name  = url_decode(part.substr(0, eq));
        auto value = eq == std::string_view::npos ? std::string()
                                                  : url_decode(part.substr(eq + 1));
        if (has_nul(name) || has_nul(value))
            return std::nullopt;
        if (!fields.emplace(std::move(name), std::move(value)).second)
            return std::nullopt;
    }

    if (fields["login"].empty() || fields["login"] != login)
        return std::nullopt;

    const auto* app = providers.find_default_by_client_id(fields["client_id"]);
    if (!app || !is_registered_redirect_uri(*app, fields["redirect_uri"]))
        return std::nullopt;

    return ProviderRequest{fields["redirect_uri"], fields["state"]};
}

/// The provider's error as the application sees it: a code and a text of ours.
/// Only the outcomes that mean the same for the application keep their code; any
/// other describes this server's own registration at the provider, not the
/// application's request (RFC 6749 §4.1.2.1), and reads as server_error.
static std::pair<std::string_view, std::string_view> provider_error(std::string_view error)
{
    if (error == "access_denied")
        return {error, "The sign-in at the provider was cancelled or refused."};
    if (error == "temporarily_unavailable")
        return {error, "The sign-in provider is temporarily unavailable."};
    return {"server_error", "The sign-in provider could not complete the request."};
}

// ─── do_get ─────────────────────────────────────────────────────────────────

void AuthServer::do_get(const HttpRequest& req, HttpResponse& resp)
{
    const auto action = extract_action(req.path);

    const auto host = get_host(req);
    const auto* site = sites_.find(host);

    const std::string redirect_identifier = site ? site->oauth2.identifier : "";
    const std::string redirect_secret     = site ? site->oauth2.secret     : "";
    const std::string redirect_consent    = site ? site->oauth2.consent    : "";
    const std::string redirect_callback   = site ? site->oauth2.callback   : "";
    const std::string redirect_err        = site ? site->oauth2.error      : "";

    // As StringParams does for a body: a NUL byte in any query parameter is
    // refused before the parameters are read (see has_nul).
    for (const auto& [name, value] : req.params) {
        if (has_nul(name) || has_nul(value)) {
            redirect_error(resp, redirect_err, 400, "invalid_request",
                           "The request parameters must not contain a NUL byte.");
            return;
        }
    }

    static const std::vector<std::string> kResponseTypes{"code", "token"};
    static const std::vector<std::string> kAccessTypes{"online", "offline"};
    // "login" is the OpenID Connect Core §3.1.2.1 spelling; "signin" is this
    // server's, kept because clients use it. Both name the same screen — see
    // wants_prompt below, which reads them as one.
    static const std::vector<std::string> kPrompts{
        "none", "login", "signin", "secret", "consent", "select_account"};

    std::vector<std::string> valid, invalid;

    if (action == "authorize" || action == "auth") {

        const auto& response_type = req.param("response_type");
        const auto& client_id     = req.param("client_id");
        const auto& access_type   = req.param("access_type");
        const auto& redirect_uri  = req.param("redirect_uri");
        const auto& scope         = req.param("scope");
        const auto& state         = req.param("state");
        const auto& prompt        = req.param("prompt");
        const auto& max_age       = req.param("max_age");
        const auto& code_challenge        = req.param("code_challenge");
        const auto& code_challenge_method = req.param("code_challenge_method");

        if (redirect_uri.empty()) {
            redirect_error(resp, redirect_err, 400, "invalid_request",
                           "Parameter value redirect_uri cannot be empty.");
            return;
        }

        // Client, redirect_uri and scope — checked together, and against the local
        // provider's registration only.
        auto* app = validate_client(resp, redirect_err, client_id, redirect_uri, scope);
        if (!app)
            return;

        // prompt is read first, before anything else is validated, because it
        // decides how every error below is answered: prompt=none means the client
        // asked to be told rather than to have its user interrupted, and an error
        // page is an interruption. Its own token list, not the shared valid/invalid
        // pair — response_type is parsed after this and would overwrite it.
        std::vector<std::string> prompts, bad_prompts;

        parse_string_list(prompt, kPrompts, prompts, bad_prompts);
        if (!bad_prompts.empty()) {
            // Whether this client would have accepted a silent answer cannot be
            // known from a prompt that did not parse, so this one keeps the screen.
            redirect_error(resp, redirect_err, 400, "unsupported_prompt_type",
                           fmt::format("Some requested prompt type were invalid: "
                                       "{{valid=[{}], invalid=[{}]}}",
                                       join_strings(prompts, ", "),
                                       join_strings(bad_prompts, ", ")));
            return;
        }

        // A prompt that names a screen means the client wants that screen shown,
        // even when the user is already signed in.
        const auto wants_prompt = [&prompts](std::string_view value) {
            return std::find(prompts.begin(), prompts.end(), value) != prompts.end();
        };

        const bool wants_signin = wants_prompt("signin") || wants_prompt("login");

        const bool silent = wants_prompt("none");

        // Where a rejected request goes. client_id and redirect_uri are validated
        // above, which is what RFC 6749 §4.1.2.1 and OpenID Connect Core §3.1.2.6
        // require before an error may be sent to the client's own address instead of
        // shown to the user. Below that line the answer is the error page, as before.
        const auto fail = [&](int code, std::string_view error,
                              std::string_view description) {
            if (silent)
                redirect_client_error(resp, redirect_uri, error, description, state);
            else
                redirect_error(resp, redirect_err, code, error, description);
        };

        // prompt=none says "show the user nothing at all". Pairing it with a value
        // that names a screen asks for both, and OpenID Connect Core §3.1.2.1 makes
        // that an error rather than letting the server pick a winner.
        if (silent && prompts.size() > 1) {
            fail(400, "invalid_request",
                 "prompt=none must not be combined with any other prompt value.");
            return;
        }

        // Validate response_type
        parse_string_list(response_type, kResponseTypes, valid, invalid);
        if (!invalid.empty()) {
            fail(400, "unsupported_response_type",
                 fmt::format("Some requested response type were invalid: "
                             "{{valid=[{}], invalid=[{}]}}",
                             join_strings(valid, ", "),
                             join_strings(invalid, ", ")));
            return;
        }

        // `valid` is reused by the parses below — capture what we need now.
        const bool wants_code =
            std::find(valid.begin(), valid.end(), "code") != valid.end();
        const bool wants_token =
            std::find(valid.begin(), valid.end(), "token") != valid.end();

        // Validate access_type.
        //
        // Meaningless only when the response is purely implicit: there is no code to
        // exchange, so there is no refresh token for offline access to describe.
        // A hybrid "code token" still has the code half, and access_type still
        // applies to it — which the previous whole-string comparison happened to get
        // right and a plain token-wise test would have got wrong.
        auto access_types = kAccessTypes;
        if (wants_token && !wants_code)
            access_types.clear();

        if (!access_type.empty()) {
            bool at_ok = false;
            for (const auto& at : access_types) {
                if (at == access_type) { at_ok = true; break; }
            }
            if (!at_ok) {
                fail(400, "invalid_request",
                     fmt::format("Invalid access_type: {}", access_type));
                return;
            }
        }

        // Validate max_age. OpenID Connect defines it as "Non-negative integer
        // Seconds"; a value that is not one is a malformed request, not a hint to
        // ignore — ignoring it would answer a demand for a fresh sign-in with a
        // stale session and look like it had complied.
        if (!max_age.empty()) {
            // Digits, and few enough of them to be an integer on the other side.
            // daemon.authorization_code takes pMaxAge integer: "99999999999999" is
            // all digits, passes a syntax check, and then overflows in the database
            // — answering a malformed request with server_error, which says the
            // server broke when in fact the client sent nonsense.
            const bool digits =
                max_age.find_first_not_of("0123456789") == std::string::npos;
            const bool in_range =
                max_age.size() <= 10 && (max_age.size() < 10 || max_age <= "2147483647");

            if (!digits || !in_range) {
                fail(400, "invalid_request",
                     "max_age must be a non-negative integer number of seconds.");
                return;
            }
        }

        // The client and its redirect_uri are known by now, so a malformed PKCE
        // pair goes back to the client (RFC 7636 §4.4.1), on every prompt.
        if (const auto pkce = pkce_error(code_challenge, code_challenge_method); !pkce.empty()) {
            redirect_client_error(resp, redirect_uri, "invalid_request", pkce, state);
            return;
        }

        // The challenge binds a code; a purely implicit response has none, and
        // accepting it there would let the client believe it is protected.
        if (!code_challenge.empty() && !wants_code) {
            redirect_client_error(resp, redirect_uri, "invalid_request",
                                  "code_challenge applies to response_type=code.", state);
            return;
        }

        const bool interactive = wants_signin || wants_prompt("secret") ||
                                 wants_prompt("consent") || wants_prompt("select_account");

        // The original request, ready to be appended to whichever page we send
        // the browser to — so that the flow resumes where it left off.
        // Encoded like every other parameter here. These two were the exception, and
        // the result goes straight into a Location header — parse_string_list keeps
        // response_type to a known word, but client_id is whatever was registered,
        // and a header is no place to find out that assumption was wrong.
        auto query = fmt::format("?client_id={}&response_type={}",
                                 url_encode(client_id), url_encode(response_type));

        if (!redirect_uri.empty())
            query += "&redirect_uri=" + url_encode(redirect_uri);
        if (!access_type.empty())
            query += "&access_type=" + url_encode(access_type);
        if (!scope.empty())
            query += "&scope=" + url_encode(scope);
        if (!prompt.empty())
            query += "&prompt=" + url_encode(prompt);
        if (!max_age.empty())
            query += "&max_age=" + url_encode(max_age);
        if (!state.empty())
            query += "&state=" + url_encode(state);
        if (!code_challenge.empty())
            query += "&code_challenge=" + url_encode(code_challenge) +
                     "&code_challenge_method=" + url_encode(code_challenge_method);

        // wants_prompt, not prompt == "secret": prompt is a space-separated list, so
        // comparing the whole string means "prompt=secret signin" matches neither
        // branch and lands on the identifier page — the one screen the client did
        // not ask for. The same list is already read token-wise three lines above.
        //
        // No relative location: an empty oauth2.identifier (or oauth2.secret) would
        // make redirect_login read as "?client_id=…", which the browser resolves
        // against /oauth2/authorize and lands right back here — a redirect loop, worse
        // than the finite 404 it replaced. Kept empty when there is no page to send to,
        // and refused below rather than redirected. do_consent shares this
        // reasoning — no relative Location — and its comment points here, but the mirror
        // is only partial: do_consent always returns to the identifier page, while this
        // path also offers the secret page (prompt=secret). That branch has no
        // equivalent in the consent flow, so the asymmetry is by design, not a gap.
        const std::string login_base =
            wants_prompt("secret") ? redirect_secret : redirect_identifier;
        std::string redirect_login =
            login_base.empty() ? std::string() : login_base + query;

        // The sign-in provider the application wants opened at once. For the sign-in
        // page only, and last, so the rest of the request stays as it was. Not with
        // prompt=secret: that asks for the password page.
        if (!redirect_login.empty() && !wants_prompt("secret")) {
            if (const auto hint = provider_hint(req, providers_); !hint.empty())
                redirect_login += "&provider=" + url_encode(hint);
        }

        // What the user will be asked to agree to. An empty scope is not "nothing" —
        // the database expands it to every scope there is — so resolve it here, to
        // the list this client is registered for. The consent screen then shows the
        // same list that gets recorded, and neither is a blank cheque.
        const std::string consent_scope =
            scope.empty() ? join_strings(app->scopes, " ") : scope;

        auto consent_query = fmt::format("?client_id={}&response_type={}",
                                         url_encode(client_id), url_encode(response_type));

        consent_query += "&redirect_uri=" + url_encode(redirect_uri);
        if (!access_type.empty())
            consent_query += "&access_type=" + url_encode(access_type);
        if (!consent_scope.empty())
            consent_query += "&scope=" + url_encode(consent_scope);
        if (!prompt.empty())
            consent_query += "&prompt=" + url_encode(prompt);
        if (!max_age.empty())
            consent_query += "&max_age=" + url_encode(max_age);
        if (!state.empty())
            consent_query += "&state=" + url_encode(state);
        if (!code_challenge.empty())
            consent_query += "&code_challenge=" + url_encode(code_challenge) +
                             "&code_challenge_method=" + url_encode(code_challenge_method);

        // Where the consent screen lives. There is deliberately no fallback path:
        // guessing one sends the browser to a URL on whichever host it happened to
        // ask, and the screen only exists on the host that serves the SPA. A site
        // that has not named oauth2.consent cannot ask the question, and saying so
        // to the client beats a redirect into a 404.
        const std::string consent_page =
            redirect_consent.empty() ? std::string() : redirect_consent + consent_query;

        // Signed in already and nothing to ask: hand the client its code and be done.
        // Without this the consent screen can never complete — its "Allow" button
        // comes back here, and every answer used to be "go to the login page".
        // Whether the user has actually granted this client access is decided in
        // daemon.authorization_code, which answers consent_required when they have not.
        // Read once: on a request with no SID cookie this verifies a JWT, and the
        // silent branch below asks the same question again.
        const auto session = session_from_request(req);

        if (wants_code && !interactive) {
            if (!session.empty()) {
                issue_authorization_code(req, resp, session, client_id, redirect_uri,
                                         scope, state, access_type,
                                         redirect_login, consent_page, redirect_err,
                                         /* consent */ false, max_age, silent,
                                         code_challenge);
                return;
            }
        }

        // Nothing above could be answered without a screen, and prompt=none forbids
        // one. The client hears why on its own redirect_uri: it asked to be told
        // rather than to have its user interrupted, and OpenID Connect Core §3.1.2.1
        // names both answers. login_required when there is no session to work from;
        // interaction_required when the response type this server can issue silently
        // — an authorization code — was not the one asked for.
        if (silent) {
            // Two ways to get here. Without a session there is nobody to answer for,
            // and the client must send its user to sign in. With one, the response
            // type asked for is not the authorization code this server issues
            // silently — which is a statement about the request, not about the user,
            // so unsupported_response_type says more than interaction_required would.
            if (session.empty())
                fail(401, "login_required", "The user is not signed in.");
            else
                fail(400, "unsupported_response_type",
                     "Only response_type=code can be answered without user interaction.");
            return;
        }

        // Redirect to the login — or, when asked for, the consent — page
        if (wants_prompt("consent")) {
            if (consent_page.empty()) {
                redirect_client_error(resp, redirect_uri, "consent_required",
                                      "This server has no consent screen configured.",
                                      state);
                return;
            }
            redirect(resp, consent_page);
            return;
        }

        if (redirect_login.empty()) {
            // Names the cause, like the consent_required refusal above: this site has
            // no oauth2.identifier (nor secret) configured, so there is nowhere to send
            // the user to sign in. "Not signed in" would point at the user, who is not
            // the problem — an admin reading the client's log would hunt for a session
            // rather than the missing configuration.
            redirect_client_error(resp, redirect_uri, "access_denied",
                                  "This server has no sign-in screen configured.", state);
            return;
        }
        redirect(resp, redirect_login);

    } else if (action == "code") {

        const auto& state = req.param("state");
        auto provider_name = extract_provider(req.path);
        if (provider_name.empty())
            provider_name = "default";

        // CSRF for the external sign-in (RFC 6749 §10.12), and it is the very first
        // thing done here — before the error and code parameters are even read.
        // Every hit of this endpoint is a provider sending the browser back, and a
        // provider echoes state on the error return as much as on the success one
        // (RFC 6749 §4.1.2.1). Checking success only would leave the error branch
        // open: error and error_description are attacker-chosen text, and rendering
        // them on our own error page, under our own certificate, for anyone who
        // crafts the URL, is a phishing surface — no session is handed out, but
        // "your session expired, call this number" appears on auth.<domain>. So the
        // gate comes first and the check is unconditional.
        //
        // The state that returns must equal the one the login screen minted and kept
        // in a __Host- cookie before it sent the browser off. This is the consent
        // token's double-submit, and it holds for the same reason: an attacker on
        // another origin can neither read our cookie to forge a matching state nor
        // plant one under the __Host- prefix. The cookie is SameSite=Lax, not Strict,
        // because this return is a top-level navigation from the provider's origin —
        // a Strict cookie would not be sent and every real sign-in would fail. (The
        // old "debug" routing that compared state to a literal is gone with it: under
        // a real check that literal was a hole straight through.)
        const auto state_cookie = req.cookie(kCookieOAuthState);
        if (state.empty() || state_cookie.empty() || state != state_cookie) {
            if (state.empty() || state_cookie.empty())
                log_.warn("[AuthServer] oauth2 code refused: state {} missing (provider={})",
                          state_cookie.empty() ? "cookie" : "parameter", provider_name);
            else
                log_.warn("[AuthServer] oauth2 code refused: state mismatch (provider={})",
                          provider_name);
            // Actionable for the one legitimate way to reach it — a state cookie that
            // expired while the user registered at the provider — without helping the
            // other: it names nothing an attacker did not already send.
            redirect_error(resp, redirect_err, 403, "access_denied",
                           "The sign-in could not be verified. Please start again.");
            return;
        }

        // This sign-in is over, however it ends: the request kept for it goes with
        // every answer below, the deferred ones included (see fetch_access_token).
        const auto request_cookie = req.cookie(kCookieOAuthRequest);
        const bool has_request = !request_cookie.empty();
        if (has_request)
            clear_request_cookie(resp);

        // Only now, past the gate: a provider error the browser carried back (the
        // provider echoed our state, so this is a real return), then the code.
        const auto& error = req.param("error");
        if (!error.empty()) {
            // The application named the provider itself: the answer is its own. In
            // any other case the user came from our form and gets the error page.
            if (const auto request = provider_request(request_cookie, state, providers_)) {
                const auto [client_error, description] = provider_error(error);
                // A fixed category: the value itself is the provider's free text.
                if (client_error != error)
                    log_.warn("[AuthServer] oauth2 code: provider {} answered an "
                              "unrecognised error, returned to the client as {}",
                              shown(provider_name), client_error);
                redirect_client_error(resp, request->redirect_uri, client_error,
                                      description, request->state);
                return;
            }
            // Named by the application, yet not answerable to it: say so, or the log
            // reads the same as for a user who chose the provider on our form.
            if (has_request)
                log_.warn("[AuthServer] oauth2 code: provider {} answered an error, the "
                          "client request kept for it is not valid: error page shown",
                          shown(provider_name));
            redirect_error(resp, redirect_err, 400, error,
                           req.param("error_description"));
            return;
        }

        const auto& code = req.param("code");
        if (code.empty()) {
            redirect_error(resp, redirect_err, 400, "invalid_request",
                           "Parameter \"code\" not found.");
            return;
        }

        auto* app = providers_.find(provider_name, WEB_APP);
        if (!app) {
            redirect_error(resp, redirect_err, 400, "invalid_request",
                           fmt::format("Provider \"{}\" not found.", provider_name));
            return;
        }

        auto conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);
        resp.set_deferred(true);

        auto redir = redirect_callback;
        auto agent = get_user_agent(req, "AuthServer/2.0");
        auto real_ip = get_real_ip(req);
        auto full_origin = get_protocol(req) + "://" + host;
        fetch_access_token(conn, *app, code, full_origin,
                           redir, redirect_err, agent, real_ip, {request_cookie, state});
        return;

    } else if (action == "callback") {

        // Same loop guard as the sign-in redirect above. redirect_callback is
        // site->oauth2.callback, empty when the site did not configure it, and an empty
        // Location resolves relative to /oauth2/callback — the browser lands right back
        // here. Refuse to the site error page instead; redirect_error is itself
        // loop-safe (a JSON error when that page too is unset). redirect() adds no such
        // check of its own, so every caller keeps this one.
        if (redirect_callback.empty()) {
            // redirect_error is static and cannot log; the /error screen no longer shows
            // the prose, so name the cause here — this is a deployment fault, and
            // the log is where it has to be visible.
            log_.warn("[AuthServer] callback refused: oauth2.callback is not configured "
                      "for host \"{}\"", host);
            redirect_error(resp, redirect_err, 500, "server_error",
                           "This server has no callback page configured.");
            return;
        }
        redirect(resp, redirect_callback);

    } else if (action == "identifier") {

        do_identifier(req, resp);
        return;

    } else if (action == "providers") {

        do_providers(req, resp);
        return;

    } else {
        resp.set_status(HttpStatus::not_found)
            .set_body("", "text/plain");
        return;
    }
}

// ─── do_providers ─────────────────────────────────────────────────────────────
//
// The list an unauthenticated login screen fetches to render its "sign in through
// X" buttons. Two things make the projection here load-bearing rather than a
// formality:
//
//   1. There is no session yet — the screen calls this *before* anyone has signed
//      in — so nothing but this code decides what leaves the server. And the same
//      OAuthApp that feeds it holds client_secret. The answer is therefore built
//      field by field from a fixed set; the whole object is never serialised. Adding
//      a field to OAuthApp must not add it here by accident, which is why this does
//      not iterate keys.
//
//   2. Only providers that declare `external` appear. `default` and `bridge` are
//      this installation's own applications — their auth_uri points back at us, and
//      "sign in through ourselves" is not a button. Listing them would also put our
//      own web client_id on an anonymous endpoint for no reason.
//
// Only the `web` section is considered: the external path takes that section by a
// constant everywhere (see validate flow), so a provider is reachable through
// exactly one application, and the list must agree with it.
void AuthServer::do_providers(const HttpRequest& req, HttpResponse& resp)
{
    (void) req;

    nlohmann::json list = nlohmann::json::array();

    for (const auto& app : providers_.apps()) {
        if (!is_sign_in_provider(app))
            continue;

        // Explicit projection. Everything here is public: it ends up in the browser's
        // address bar the moment the user starts the flow. client_secret, issuers,
        // algorithm, userinfo_*, redirect/origin lists and our own scope codes are
        // none of the screen's business and are not copied.
        nlohmann::json item;
        item["provider"]     = app.provider;      // path segment: /oauth2/code/<provider>
        item["display_name"] = app.display_name;
        item["icon"]         = app.icon;
        item["client_id"]    = app.client_id;     // public; the redirect carries it anyway
        item["auth_uri"]     = app.auth_uri;      // the provider's authorize endpoint
        item["login_scope"]  = app.login_scope;   // the provider's OAuth scope string

        list.push_back(std::move(item));
    }

    resp.set_status(HttpStatus::ok)
        .set_body(list.dump(), "application/json");
}

// ─── do_post ────────────────────────────────────────────────────────────────

void AuthServer::do_post(const HttpRequest& req, HttpResponse& resp)
{
    const auto action = extract_action(req.path);

    if (action == "token") {
        do_token(req, resp);
    } else if (action == "challenge") {
        do_challenge(req, resp);
    } else if (action == "identifier") {
        do_identifier(req, resp);
    } else if (action == "consent") {
        do_consent(req, resp);
    } else if (action == "deny") {
        do_deny(req, resp);
    } else if (action == "revoke") {
        do_revoke(req, resp);
    } else {
        reply_oauth2_error(resp, HttpStatus::not_found,
                           "invalid_request", "Not found.");
    }
}

// ─── do_token ───────────────────────────────────────────────────────────────

void AuthServer::do_token(const HttpRequest& req, HttpResponse& resp)
{
    resp.set_header("Cache-Control", "no-store")
        .set_header("Pragma", "no-cache");

    // Parameters in the entity body only (RFC 6749 §3.2), for every grant:
    // content_to_json falls back to the query string when the body is empty,
    // and neither a client secret, a password nor a code_verifier belongs in a
    // URL — it ends up in access logs and proxies on the way.
    if (req.body.empty()) {
        reply_oauth2_error(resp, HttpStatus::bad_request,
                           "invalid_request",
                           "The request parameters must be sent in the body.");
        return;
    }

    auto json = content_to_json(req);

    StringParams params(json);
    const auto grant_type    = params.get("grant_type");
    const auto client_id     = params.get("client_id");
    const auto client_secret = params.get("client_secret");
    const auto redirect_uri  = params.get("redirect_uri");

    if (!params.ok()) {
        reply_oauth2_error(resp, HttpStatus::bad_request,
                           "invalid_request", params.message());
        return;
    }

    std::string auth_username;
    std::string auth_password;

    const bool is_jwt_bearer = (grant_type == "urn:ietf:params:oauth:grant-type:jwt-bearer");

    if (is_jwt_bearer) {

        if (jwt_bearer_clients_.empty()) {
            std::uint64_t held_back = 0;
            if (jwt_bearer_off_log_.pass(LogGate::clock::now(), held_back))
                log_.notice("[AuthServer] jwt-bearer refused: grant disabled "
                            "(host {}{})", get_real_ip(req), held_back_note(held_back));
            reply_oauth2_error(resp, HttpStatus::bad_request,
                               "unsupported_grant_type",
                               "The JWT bearer grant is not enabled.");
            return;
        }

        // The client authenticates itself: Basic, or client_id and
        // client_secret in the body (see jwt_bearer_client).
        const auto auth_header = req.header("Authorization");
        const bool by_header = !auth_header.empty();

        std::string id = client_id;
        std::string secret = client_secret;

        if (by_header) {
            auto auth = parse_authorization(auth_header);
            if (auth.schema != Authorization::Schema::basic) {
                // An unsupported authentication method is invalid_client,
                // answered with the scheme this endpoint accepts (§5.2).
                reply_invalid_client(resp, true, "Unsupported client authentication method.");
                return;
            }
            // RFC 6749 §2.3.1: the client identifier and password are
            // form-urlencoded before they go into the Basic credentials.
            id = url_decode(auth.username);
            secret = url_decode(auth.password);
            if (has_nul(id) || has_nul(secret)) {
                reply_invalid_client(resp, true, "Client authentication failed.");
                return;
            }
        }

        const auto* app = jwt_bearer_client(providers_, id, secret);
        if (app == nullptr) {
            // The client_id is caller input: say only whether it is known.
            log_.warn("[AuthServer] jwt-bearer refused: client authentication failed "
                      "(client {}, host {})",
                      providers_.find_default_by_client_id(id) ? "registered" : "unknown",
                      get_real_ip(req));
            reply_invalid_client(resp, by_header, "Client authentication failed.");
            return;
        }

        // Only after the client has authenticated: who may use the grant is
        // not said to a caller that has not proved who it is. A known client
        // without the grant is unauthorized_client (RFC 6749 §5.2).
        if (!jwt_bearer_client_allowed(jwt_bearer_clients_, app->client_id)) {
            std::uint64_t held_back = 0;
            if (jwt_bearer_unlisted_log_.pass(LogGate::clock::now(), held_back))
                log_.notice("[AuthServer] jwt-bearer refused: client \"{}\" not in "
                            "jwt_bearer_clients (host {}{})",
                            app->client_id, get_real_ip(req), held_back_note(held_back));
            reply_oauth2_error(resp, HttpStatus::bad_request,
                               "unauthorized_client",
                               "The client is not authorized to use the JWT bearer grant.");
            return;
        }

        auth_username = app->client_id;
        auth_password = app->client_secret;

    } else {

        const auto auth_header = req.header("Authorization");
        const auto origin = get_origin(req);

        if (auth_header.empty()) {
            auth_username = client_id;
            auth_password = client_secret;
        } else {
            auto auth = parse_authorization(auth_header);
            if (auth.schema != Authorization::Schema::basic) {
                reply_oauth2_error(resp, HttpStatus::bad_request,
                                   "invalid_request", "Invalid authorization schema.");
                return;
            }
            // RFC 6749 §2.3.1, as above.
            auth_username = url_decode(auth.username);
            auth_password = url_decode(auth.password);
            if (has_nul(auth_username) || has_nul(auth_password)) {
                reply_oauth2_error(resp, HttpStatus::bad_request,
                                   "invalid_request", "Invalid client credentials.");
                return;
            }
        }

        if (auth_username.empty()) {
            if (grant_type != "password") {
                reply_oauth2_error(resp, HttpStatus::bad_request,
                                   "invalid_request",
                                   "Parameter value client_id cannot be empty.");
                return;
            }
            // Default to the web app's client_id (client_id omitted by browser
            // to avoid exposing client_secret in DevTools).  When allowed_ips
            // is configured, only requests from those IPs may use this shortcut.
            auto* default_app = providers_.find_default(WEB_APP);
            if (default_app) {
                // allowed_ips guards the no-client_id shortcut by peer_ip
                // (who connected to our socket — nginx or direct client).
                // Default: loopback + private networks (RFC 1918).
                const auto& peer = req.peer_ip;
                bool ip_ok = false;
                if (default_app->allowed_ips.empty()) {
                    ip_ok = is_private_ip(peer);
                } else {
                    for (const auto& entry : default_app->allowed_ips) {
                        if (peer == entry || peer.starts_with(entry)) {
                            ip_ok = true;
                            break;
                        }
                    }
                }
                if (!ip_ok) {
                    reply_oauth2_error(resp, HttpStatus::bad_request,
                                       "invalid_request",
                                       "Parameter value client_id cannot be empty.");
                    return;
                }
                auth_username = default_app->client_id;
            }
        }

        if (auth_password.empty()) {
            if (auto* app = secret_fill_app(providers_, auth_username)) {

                // Validate redirect_uri if provided
                if (!redirect_uri.empty()) {
                    bool uri_ok = false;
                    for (const auto& uri : app->redirect_uris) {
                        if (uri == redirect_uri) { uri_ok = true; break; }
                    }
                    if (!uri_ok) {
                        reply_oauth2_error(resp, HttpStatus::bad_request,
                                           "invalid_request",
                                           fmt::format("Invalid parameter value for redirect_uri: "
                                                       "Non-public domains not allowed: {}",
                                                       redirect_uri));
                        return;
                    }
                }

                // Validate javascript_origins
                bool origin_ok = false;
                for (const auto& jo : app->javascript_origins) {
                    if (jo == origin) { origin_ok = true; break; }
                }
                if (!origin_ok) {
                    reply_oauth2_error(resp, HttpStatus::bad_request,
                                       "invalid_request",
                                       fmt::format("The JavaScript origin in the request, {}, "
                                                   "does not match the ones authorized for "
                                                   "the OAuth client.", origin));
                    return;
                }

                // A secret filled in from the Origin makes the client
                // effectively public, so with client_credentials_by_origin off
                // the grant is refused here (RFC 6749 §4.4 limits it to
                // confidential clients; §5.2: unauthorized_client).
                if (grant_type == "client_credentials" && !client_credentials_by_origin_) {
                    reply_oauth2_error(resp, HttpStatus::bad_request,
                                       "unauthorized_client",
                                       "The client credentials grant requires the "
                                       "client to authenticate.");
                    return;
                }

                auth_password = app->client_secret;
            }
        }

        // A client that cannot keep a secret — a native application — exchanges
        // its code and refreshes its tokens without one (RFC 6749 §2.1, RFC 8252
        // §8.4). Whether a client is such a public one is the database's to say:
        // it holds the flag, requires PKCE for its code, and refuses the secret
        // that is missing here to every client without the flag. So only these
        // two grants, and only for a client of this installation, go on to the
        // database without a secret; every other request is answered as before.
        const bool public_grant =
            grant_type == "authorization_code" || grant_type == "refresh_token";

        if (auth_password.empty()) {
            const auto* app = providers_.find_by_client_id(auth_username);
            if (!public_grant || app == nullptr || app->external) {
                reply_oauth2_error(resp, HttpStatus::bad_request,
                                   "invalid_request",
                                   "Parameter value client_secret cannot be empty.");
                return;
            }
        }
    }

    const auto agent = get_user_agent(req, "AuthServer/2.0");
    const auto host  = get_real_ip(req);
    const auto hostname = get_host(req);

    auto sql = fmt::format("SELECT * FROM daemon.token({}, {}, {}::jsonb, {}, {});",
                           pq_quote_literal(auth_username),
                           pq_quote_literal(auth_password),
                           // Invalid UTF-8 from a url-decoded form or query
                           // would make dump() throw: replaced instead.
                           pq_quote_literal(json.dump(-1, ' ', false,
                               nlohmann::json::error_handler_t::replace)),
                           pq_quote_literal(agent),
                           pq_quote_literal(host));

    resp.set_deferred(true);
    auto conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);

    const bool is_service = (grant_type == "client_credentials");

    // quiet: the statement carries daemon.token's arguments — the end user's
    // password on grant_type=password, a client secret on client_credentials
    // and on the JWT bearer grant.
    pool_.execute(std::move(sql),
        // on_result
        [conn, hostname, is_service](std::vector<PgResult> results) {
            HttpResponse r;
            r.set_header("Cache-Control", "no-store")
             .set_header("Pragma", "no-cache");

            if (results.empty() || !results[0].ok()) {
                auto msg = results.empty() ? "no results"
                                           : results[0].error_message();
                reply_oauth2_error(r, HttpStatus::internal_server_error,
                                   "server_error", msg);
                conn->send_response(r);
                return;
            }

            auto body = results[0].value(0, 0);

            try {
                auto result_json = nlohmann::json::parse(body);

                // Check for OAuth2 error in PG result
                if (result_json.contains("error")) {
                    auto& err_obj = result_json["error"];
                    int code = err_obj.value("code", 400);
                    auto error = err_obj.value("error", "invalid_request");
                    auto message = err_obj.value("message", "Invalid request.");
                    // ParseMessage already answers with a three-digit code; this
                    // divided one that never arrives.

                    if (code < 0) code = 400;

                    auto status = error_code_to_status(code);
                    reply_oauth2_error(r, status, error, message);
                    conn->send_response(r);
                    return;
                }

                auto access_token  = result_json.value("access_token", "");
                auto refresh_token = result_json.value("refresh_token", "");
                auto session       = result_json.value("session", "");

                if (is_service) {
                    set_service_cookies(r, access_token, refresh_token);
                } else {
                    set_secure_cookies(r, access_token, refresh_token,
                                       session, "");
                }

                r.set_status(HttpStatus::ok)
                 .set_body(body, "application/json");

            } catch (const std::exception& e) {
                reply_oauth2_error(r, HttpStatus::internal_server_error,
                                   "server_error", e.what());
            }

            conn->send_response(r);
        },
        // on_exception
        [conn](std::string_view error) {
            HttpResponse r;
            r.set_header("Cache-Control", "no-store")
             .set_header("Pragma", "no-cache");
            reply_oauth2_error(r, HttpStatus::internal_server_error,
                               "server_error", error);
            conn->send_response(r);
        },
        /*quiet=*/true);
}

// ─── do_challenge ───────────────────────────────────────────────────────────
//
// The authorization challenge endpoint of OAuth 2.0 for first-party
// applications: an application with its own sign-in screen asks for a one-time
// code sent by SMS (step 1: login_hint and a PKCE S256 code_challenge) and
// trades it for an authorization code (step 2: auth_session and otp), which it
// then exchanges at /oauth2/token with its code_verifier.
//
// Which client may do this, the limits on sending codes, the codes themselves
// and every answer are the database's: daemon.authorization_challenge holds the
// per-client flag and decides. This handler only keeps the request out of the
// URL, refuses a client this installation does not issue, and relays the
// answer — status, body and Retry-After — as the database wrote it. No client
// secret is asked for or sent: the clients this serves cannot keep one.
//
// The answer is {"code": <status>, "body": {...}[, "retry_after": <seconds>]};
// a request the database could not complete comes in the error envelope of
// daemon.token instead and is answered the same way. Nothing here is cached:
// the bodies carry auth_session and authorization_code.

// An error answer of this endpoint. No WWW-Authenticate: nothing here is a
// bearer token, and a client authentication failure is invalid_client.
static void reply_challenge_error(HttpResponse& resp, HttpStatus status,
                                  std::string_view error,
                                  std::string_view description)
{
    resp.set_status(status)
        .set_body(fmt::format(R"({{"error":"{}","error_description":"{}"}})",
                              json_escape(error), json_escape(description)),
                  "application/json");
}

// What the caller is told when the database could not answer. The detail —
// a missing function, an error of the statement — is in the pool's log, not
// in an answer to an unauthenticated caller.
static constexpr std::string_view kChallengeFailed =
    "The authorization server could not complete the request.";

void AuthServer::do_challenge(const HttpRequest& req, HttpResponse& resp)
{
    // Every answer, refusals included: a refusal still carries auth_session.
    resp.set_header("Cache-Control", "no-store");

    // Parameters in the entity body only, as on /oauth2/token: the phone
    // number, the code and auth_session do not belong in a URL.
    if (req.body.empty()) {
        reply_challenge_error(resp, HttpStatus::bad_request,
                              "invalid_request",
                              "The request parameters must be sent in the body.");
        return;
    }

    auto json = content_to_json(req);

    StringParams params(json);
    const auto client_id = params.get("client_id");
    // Read for their type only: each must be a string when present. Their
    // values are the database's to check.
    for (const char* key : {"response_type", "scope", "code_challenge",
                            "code_challenge_method", "login_hint", "hashcode",
                            "auth_session", "otp"})
        params.get(key);

    if (!params.ok()) {
        reply_challenge_error(resp, HttpStatus::bad_request,
                              "invalid_request", params.message());
        return;
    }

    if (client_id.empty()) {
        reply_challenge_error(resp, HttpStatus::bad_request,
                              "invalid_request", "Missing parameter: client_id");
        return;
    }

    // Only a client this installation issues; whether it may use the endpoint
    // is then the database's flag. The same answer the database gives for a
    // client it does not know.
    if (providers_.find_default_by_client_id(client_id) == nullptr) {
        reply_invalid_client(resp, false, "The OAuth 2.0 client was not found.");
        return;
    }

    // Not asked for, and not passed on: a client library that always sends
    // its secret does not get it written into the statement.
    json.erase("client_secret");

    const auto agent = get_user_agent(req, "AuthServer/2.0");
    const auto host  = get_real_ip(req);

    auto sql = fmt::format("SELECT daemon.authorization_challenge({}, {}::jsonb, {}, {});",
                           pq_quote_literal(client_id),
                           // Invalid UTF-8 from a url-decoded form would make
                           // dump() throw: replaced instead.
                           pq_quote_literal(json.dump(-1, ' ', false,
                               nlohmann::json::error_handler_t::replace)),
                           pq_quote_literal(agent),
                           pq_quote_literal(host));

    resp.set_deferred(true);
    auto conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);

    // quiet: the statement carries the phone number, the one-time code and
    // auth_session.
    pool_.execute(std::move(sql),
        // on_result
        [conn](std::vector<PgResult> results) {
            HttpResponse r;
            r.set_header("Cache-Control", "no-store");

            if (results.empty() || !results[0].ok()) {
                reply_challenge_error(r, HttpStatus::internal_server_error,
                                      "server_error", kChallengeFailed);
                conn->send_response(r);
                return;
            }

            try {
                auto result_json = nlohmann::json::parse(results[0].value(0, 0));

                if (result_json.contains("error")) {
                    auto& err_obj = result_json["error"];
                    int code = err_obj.value("code", 400);
                    auto error = err_obj.value("error", "invalid_request");
                    auto message = err_obj.value("message", "Invalid request.");

                    if (code < 0) code = 400;

                    reply_challenge_error(r, error_code_to_status(code), error, message);
                    conn->send_response(r);
                    return;
                }

                const auto code   = result_json.value("code", 0);
                const auto status = status_from_code(code);
                const auto body   = result_json.find("body");

                if (!status || body == result_json.end() || !body->is_object()) {
                    reply_challenge_error(r, HttpStatus::internal_server_error,
                                          "server_error", kChallengeFailed);
                    conn->send_response(r);
                    return;
                }

                // Seconds, a non-negative integer (RFC 9110 §10.2.3), and only
                // where it means something: on 429.
                if (const auto retry = result_json.find("retry_after");
                    *status == HttpStatus::too_many_requests &&
                    retry != result_json.end() && retry->is_number()) {
                    const auto seconds = std::ceil(retry->get<double>());
                    if (seconds >= 0 && seconds <= 86400)
                        r.set_header("Retry-After",
                                     std::to_string(static_cast<long>(seconds)));
                }

                r.set_status(*status)
                 .set_body(body->dump(), "application/json");

            } catch (const std::exception&) {
                reply_challenge_error(r, HttpStatus::internal_server_error,
                                      "server_error", kChallengeFailed);
            }

            conn->send_response(r);
        },
        // on_exception
        [conn](std::string_view) {
            HttpResponse r;
            r.set_header("Cache-Control", "no-store");
            reply_challenge_error(r, HttpStatus::internal_server_error,
                                  "server_error", kChallengeFailed);
            conn->send_response(r);
        },
        /*quiet=*/true);
}

// ─── do_revoke ──────────────────────────────────────────────────────────────
//
// What entitles a caller to this endpoint is holding a token of the session it
// closes. Whoever holds that token can already do everything the session can;
// closing it only takes power away. So no client authentication is
// asked for (RFC 7009 §2.1 wants it from confidential clients): here it could be
// stood in for by the Origin header and would add nothing the token does not.
//
// The browser form needs one more thing. __Secure-AT is SameSite=None, so a page
// on any site can make a signed-in browser POST here with its cookies attached,
// and a sign-out anyone can trigger is a way to end someone else's session.
// Origin cannot be relied on to tell such a request apart: a proxy in front of
// the sign-in host may overwrite it, and one that passes it through still gives a
// request with none, or with one that is not a URL (the opaque "null"), the host's
// own (see from_consent_screen), so a forged request can read as ours. Two things
// can, and both are required:
//
//   - __Host-SID. It is SameSite=Lax, and a browser does not attach a Lax cookie
//     to a cross-site POST, so its presence says the request came from this site.
//   - Sec-Fetch-Site, where the browser sends it, is same-origin or none. Lax
//     still rides along from a sibling subdomain — same-site is not same-origin —
//     and a sibling whose https was taken is the very threat the __Host- prefix
//     is there for. The front end calls this endpoint on its own host (/oauth2/
//     is proxied there), so a legitimate call is same-origin.
//
// Refused, the cookies are left alone — erasing them is itself the sign-out a
// forged request is after, and a Set-Cookie on the answer to one would do it.

void AuthServer::do_revoke(const HttpRequest& req, HttpResponse& resp)
{
    const auto peer = get_real_ip(req);

    if (!req.body.empty()) {
        // RFC 7009 §2. Read from the body only: content_to_json falls back to the
        // query string when there is no body, and a token in a URL is a token in
        // every access log on the way.
        const auto json = content_to_json(req);

        const auto token = json_string(json, "token");
        const auto hint  = json_string(json, "token_type_hint");

        // Access, refresh and id tokens alike, under any hint or none: the
        // database searches all three (§2.1), so nothing is refused here for its
        // type or its hint. A value no token can have is a request that mangled
        // its token on the way (check_revoke_token): refused out loud, since a 200
        // would tell the client the token is gone.
        const auto check = check_revoke_token(token);

        if (check.verdict == RevokeTokenCheck::Verdict::malformed) {
            log_.warn("[AuthServer] revoke refused from {}: {}", peer, check.description);
            reply_oauth2_error(resp, HttpStatus::bad_request, "invalid_request",
                               check.description);
            return;
        }

        resp.set_deferred(true);
        revoke_token(arm_revoke(std::static_pointer_cast<HttpConnection>(req.connection_ctx),
                                /*browser=*/false, peer),
                     token, hint, peer);
        return;
    }

    const auto access_token  = req.cookie(kCookieAT);
    const auto refresh_token = req.cookie(kCookieRT);

    const bool holds_credentials =
        !access_token.empty() || !refresh_token.empty() ||
        !req.cookie(kCookieSAT).empty() || !req.cookie(kCookieSRT).empty() ||
        !req.cookie(kCookieSID).empty();

    // Signed out already: nothing to close, nothing to erase.
    if (!holds_credentials) {
        resp.set_status(HttpStatus::ok);
        return;
    }

    const auto fetch_site = req.header("Sec-Fetch-Site");
    const bool foreign_fetch =
        !fetch_site.empty() && fetch_site != "same-origin" && fetch_site != "none";

    if (req.cookie(kCookieSID).empty() || foreign_fetch) {
        if (foreign_fetch)
            log_.warn("[AuthServer] revoke refused from {}: Sec-Fetch-Site: {}",
                      peer, fetch_site);
        else
            log_.warn("[AuthServer] revoke refused from {}: credential cookies without "
                      "__Host-SID — a cross-site request, or a browser signed in before "
                      "the cookie existed", peer);
        reply_oauth2_error(resp, HttpStatus::bad_request, "invalid_request",
                           "Sign-out must come from a page of this site.");
        return;
    }

    // A refresh token alone names no session daemon.session_close can reach, and
    // daemon.refresh_token will not renew without the access token it belongs to.
    // Erasing the cookies is all that is left to do.
    if (access_token.empty()) {
        log_.notice("[AuthServer] revoke from {}: no access token, cookies erased, "
                    "no session closed", peer);
        clear_secure_cookies(resp);
        resp.set_status(HttpStatus::ok);
        return;
    }

    JwtKeyResolver key_resolver = [this](std::string_view kid, std::string_view provider) {
        return get_public_key(kid, provider);
    };

    auto conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);

    // Checked here only to turn away what is not a token of ours at all — the
    // database answers malformed input with an exception, which would read as its
    // own failure. Whether the token is still valid is not decided here: that
    // depends on this host's clock, and the database keeps its own.
    try {
        verify_jwt(access_token, providers_, key_resolver);
    } catch (const JwtExpiredError&) {
        // The ordinary case, not an edge: the access token lives an hour, a watch
        // longer than that, and the cookies sixty days. With a refresh token the
        // pair is renewed below; without one the database still gets the last
        // word — it reads "gone" if its clock agrees, and closes the session if not.
    } catch (const std::exception& e) {
        // Not a token of ours, or not a token at all. There is no session it could
        // close; to RFC 7009 §2.2 an invalid token is not an error.
        log_.warn("[AuthServer] revoke from {}: access token rejected ({}), cookies "
                  "erased", peer, e.what());
        clear_secure_cookies(resp);
        resp.set_status(HttpStatus::ok);
        return;
    }

    resp.set_deferred(true);

    auto deferred = arm_revoke(std::move(conn), /*browser=*/true, peer);

    if (!refresh_token.empty())
        revoke_with_refresh(std::move(deferred), access_token, refresh_token, peer);
    else
        revoke_session(std::move(deferred), access_token, /*browser=*/true, peer);
}

std::shared_ptr<DeferredResponse> AuthServer::arm_revoke(std::shared_ptr<HttpConnection> conn,
                                                         bool browser, const std::string& peer)
{
    // A query still waiting when the deadline passes is left to run: the client
    // has been told to assume its token lives, and a token closed after all is
    // found no more on the retry — 200 either way.
    return DeferredResponse::arm(std::move(conn), loop_, kRevokeWindow,
        [this, browser, peer](HttpResponse& r) {
            log_.error("[AuthServer] revoke from {}: no answer from the database in {} s",
                       peer, kRevokeWindow.count());
            if (browser)
                clear_secure_cookies(r);
            reply_oauth2_error(r, HttpStatus::service_unavailable, "temporarily_unavailable",
                               browser ? "The session could not be closed. Try again later."
                                       : "The token could not be revoked. Try again later.");
        });
}

void AuthServer::revoke_token(std::shared_ptr<DeferredResponse> deferred,
                              const std::string& token, const std::string& hint,
                              const std::string& peer)
{
    const auto fail = [this, deferred, peer](std::string_view why) {
        // RFC 7009 §2.2.1: 503, and the client must assume the token is still
        // valid.
        log_.error("[AuthServer] revoke from {}: token not revoked: {}", peer, why);
        HttpResponse r;
        reply_oauth2_error(r, HttpStatus::service_unavailable, "temporarily_unavailable",
                           "The token could not be revoked. Try again later.");
        deferred->respond(r);
    };

    pool_.execute(session_revoke_sql(token, hint),
        [this, deferred, peer, fail](std::vector<PgResult> results) {
            if (results.empty() || !results[0].ok()) {
                const char* msg = results.empty() ? nullptr : results[0].error_message();
                fail(msg ? msg : "no answer to the revocation");
                return;
            }
            if (results[0].rows() == 0 || results[0].columns() == 0) {
                fail("the revocation answered no row");
                return;
            }

            const auto answer = read_session_revoke(results[0].value(0, 0));

            if (revoke_http_status(answer) != 200) {
                fail(answer.message);
                return;
            }

            // not_found needs no line: to §2.2 an invalid token is not an error —
            // expired, unknown, revoked already, or not a token of ours at all.
            if (answer.status == RevokeAnswer::Status::revoked)
                log_.info("[AuthServer] revoke from {}: token revoked, session closed", peer);

            HttpResponse r;
            r.set_status(HttpStatus::ok);
            deferred->respond(r);
        },
        fail,
        // quiet: the statement carries the token. A repeat after a lost
        // connection is harmless: a token revoked by the first run is found no
        // more, and the answer is 200 either way.
        /*quiet=*/true, PgRetry::if_lost);
}

void AuthServer::revoke_session(std::shared_ptr<DeferredResponse> deferred,
                                const std::string& access_token,
                                bool browser, const std::string& peer)
{
    db_platform::close_session(pool_, access_token,
        [this, deferred, browser, peer](const db_platform::SessionCloseResult& result) {
            using Status = db_platform::SessionCloseResult::Status;

            HttpResponse r;

            // The browser's cookies go on every answer past the guard, a failure
            // included: the button promises that this terminal holds no
            // credentials afterwards, whatever the database said.
            if (browser)
                clear_secure_cookies(r);

            switch (result.status) {
                case Status::closed:
                    log_.info("[AuthServer] revoke from {}: session closed", peer);
                    r.set_status(HttpStatus::ok);
                    break;

                case Status::gone:
                    r.set_status(HttpStatus::ok);
                    break;

                case Status::refused:
                    // An invalid token is not an error to RFC 7009 §2.2, but a
                    // refusal the caller never hears of must at least be seen here.
                    log_.warn("[AuthServer] revoke from {}: refused by the database: {}",
                              peer, result.message);
                    r.set_status(HttpStatus::ok);
                    break;

                case Status::failed:
                    // RFC 7009 §2.2.1: 503, and the client must assume the token
                    // is still valid.
                    log_.error("[AuthServer] revoke from {}: session not closed: {}",
                               peer, result.message);
                    reply_oauth2_error(r, HttpStatus::service_unavailable,
                                       "temporarily_unavailable",
                                       "The session could not be closed. Try again later.");
                    break;
            }

            deferred->respond(r);
        });
}

void AuthServer::revoke_with_refresh(std::shared_ptr<DeferredResponse> deferred,
                                     const std::string& access_token,
                                     const std::string& refresh_token,
                                     const std::string& peer)
{
    const auto fail = [this, deferred, peer](std::string_view why) {
        log_.error("[AuthServer] revoke from {}: session not closed: {}", peer, why);
        HttpResponse r;
        clear_secure_cookies(r);
        reply_oauth2_error(r, HttpStatus::service_unavailable, "temporarily_unavailable",
                           "The session could not be closed. Try again later.");
        deferred->respond(r);
    };

    // quiet: the statement carries both tokens, the refresh token among them — the
    // longest-lived credential there is.
    pool_.execute(fmt::format("SELECT daemon.refresh_token({}, {})",
                              pq_quote_literal(access_token),
                              pq_quote_literal(refresh_token)),
        [this, deferred, peer, fail](std::vector<PgResult> results) {
            if (results.empty() || !results[0].ok() ||
                results[0].rows() == 0 || results[0].columns() == 0) {
                const char* msg = results.empty() ? nullptr : results[0].error_message();
                fail(msg ? msg : "no answer to the token refresh");
                return;
            }

            const char* v = results[0].value(0, 0);
            nlohmann::json j;
            try {
                j = nlohmann::json::parse(v ? v : "");
            } catch (const std::exception&) {
                fail("the token refresh answered something that is not json");
                return;
            }

            if (j.contains("error")) {
                const auto& e = j["error"];

                int code = 400;
                std::string error, message;
                try {
                    if (e.is_object()) {
                        code    = e.value("code", 400);
                        error   = e.value("error", "");
                        message = e.value("message", "");
                    }
                } catch (const nlohmann::json::exception&) {
                    fail(j.dump());
                    return;
                }

                if (code >= 500) {
                    fail(message.empty() ? j.dump() : message);
                    return;
                }

                // Refused. Usually the session is simply gone — its tokens expired
                // or were swept (ERR-401-008). But "Malformed refresh token" is also
                // what a refresh token rotated by someone else more than the reuse
                // window ago looks like, and then a session lives on that nothing
                // here can reach: the pair that closes it is not ours. Either way
                // the terminal is cleared; the log says which of the two it was.
                log_.warn("[AuthServer] revoke from {}: the refresh was refused ({} {}: "
                          "{}), no session closed from here", peer, code, error, message);

                HttpResponse r;
                clear_secure_cookies(r);
                r.set_status(HttpStatus::ok);
                deferred->respond(r);
                return;
            }

            const auto renewed = json_string(j, "access_token");
            if (renewed.empty()) {
                fail("the token refresh returned no access token");
                return;
            }

            revoke_session(deferred, renewed, /*browser=*/true, peer);
        },
        [fail](std::string_view error) {
            fail(error);
        },
        /*quiet=*/true);
}

// ─── session_from_request ───────────────────────────────────────────────────

std::string AuthServer::session_from_request(const HttpRequest& req) const
{
    // __Host-SID carries the session code itself. Only the prefixed name is read:
    // keeping the old bare "SID" for compatibility would hand the injection route
    // straight back, because this value is trusted without a signature and is read
    // ahead of the token below.
    //
    // A browser still holding the old cookie falls through to __Secure-AT and stays
    // signed in until that expires — but only over https, since __Secure-AT needs the
    // same secure origin this cookie now does. That softness is not a property of the
    // rename; it belongs to the cookie scheme as a whole, which a deployment without
    // TLS cannot use at all. Such a deployment authenticates by Authorization: Bearer
    // or the Session+Secret pair, and neither passes through here.
    auto sid = req.cookie(kCookieSID);
    if (!sid.empty())
        return sid;

    // Otherwise take it from the access token: "sub" is the session code.
    auto token = req.cookie(kCookieAT);
    if (token.empty())
        return {};

    JwtKeyResolver key_resolver = [this](std::string_view kid, std::string_view provider) {
        return get_public_key(kid, provider);
    };

    try {
        return verify_jwt(token, providers_, key_resolver).sub;
    } catch (const std::exception&) {
        // Expired or unverifiable — treat as "not signed in".
        return {};
    }
}

// ─── redirect_client_error ──────────────────────────────────────────────────

// An OAuth2 error that belongs to the *client*, delivered where the spec says it
// goes: back to its redirect_uri. Distinct from redirect_error, which sends the
// browser to the site's own error page — right for a request we cannot attribute
// to a registered client, wrong once we can, because then the client is the party
// that has to see what went wrong.
void AuthServer::redirect_client_error(HttpResponse& resp,
                                       const std::string& redirect_uri,
                                       std::string_view error,
                                       std::string_view description,
                                       const std::string& state)
{
    auto location = redirect_uri;
    location += (location.find('?') == std::string::npos) ? '?' : '&';
    location += "error=" + url_encode(std::string(error));
    location += "&error_description=" + url_encode(std::string(description));
    if (!state.empty())
        location += "&state=" + url_encode(state);

    redirect(resp, location);
}

// ─── validate_client ────────────────────────────────────────────────────────

const OAuthApp* AuthServer::validate_client(HttpResponse& resp,
                                            const std::string& redirect_err,
                                            const std::string& client_id,
                                            const std::string& redirect_uri,
                                            const std::string& scope) const
{
    // Local provider only. find_by_client_id searches every provider, so an entry
    // under google or yandex would answer here too — and that entry exists to let
    // us verify *their* tokens, not to make its holder a client of ours with a
    // say over our users' accounts.
    auto* app = providers_.find_default_by_client_id(client_id);
    if (!app) {
        redirect_error(resp, redirect_err, 401, "invalid_client",
                       "The OAuth client was not found.");
        return nullptr;
    }

    // Validate redirect_uri
    if (!is_registered_redirect_uri(*app, redirect_uri)) {
        redirect_error(resp, redirect_err, 400, "invalid_request",
                       fmt::format("Invalid parameter value for redirect_uri: "
                                   "Non-public domains not allowed: {}",
                                   redirect_uri));
        return nullptr;
    }

    // Validate scope
    std::vector<std::string> valid, invalid;
    parse_string_list(scope, app->scopes, valid, invalid);
    if (!invalid.empty()) {
        redirect_error(resp, redirect_err, 400, "invalid_scope",
                       fmt::format("Some requested scopes were invalid: "
                                   "{{valid=[{}], invalid=[{}]}}",
                                   join_strings(valid, ", "),
                                   join_strings(invalid, ", ")));
        return nullptr;
    }

    return app;
}

// ─── read_consent_answer ────────────────────────────────────────────────────

std::optional<AuthServer::ConsentAnswer>
AuthServer::read_consent_answer(const HttpRequest& req, HttpResponse& resp,
                                const std::string& redirect_err) const
{
    // Body only. content_to_json falls back to the query string when the body is
    // empty, and a token that can arrive in a URL ends up in access logs, Referer
    // headers and browser history. The consent screen posts a form; anything else
    // is not the consent screen.
    if (req.body.empty()) {
        redirect_error(resp, redirect_err, 400, "invalid_request",
                       "The consent answer must be submitted as a request body.");
        return std::nullopt;
    }

    auto json = content_to_json(req);

    StringParams params(json);
    ConsentAnswer answer;
    answer.client_id             = params.get("client_id");
    answer.redirect_uri          = params.get("redirect_uri");
    answer.scope                 = params.get("scope");
    answer.state                 = params.get("state");
    answer.access_type           = params.get("access_type");
    answer.response_type         = params.get("response_type", "code");
    answer.consent_token         = params.get("consent_token");
    answer.max_age               = params.get("max_age");
    answer.code_challenge        = params.get("code_challenge");
    answer.code_challenge_method = params.get("code_challenge_method");

    if (!params.ok()) {
        redirect_error(resp, redirect_err, 400, "invalid_request", params.message());
        return std::nullopt;
    }

    if (answer.redirect_uri.empty()) {
        redirect_error(resp, redirect_err, 400, "invalid_request",
                       "Parameter value redirect_uri cannot be empty.");
        return std::nullopt;
    }

    if (!validate_client(resp, redirect_err, answer.client_id, answer.redirect_uri,
                         answer.scope))
        return std::nullopt;

    return answer;
}

// ─── from_consent_screen ────────────────────────────────────────────────────

bool AuthServer::from_consent_screen(const HttpRequest& req, HttpResponse& resp,
                                     const std::string& redirect_err,
                                     const ConsentAnswer& answer,
                                     std::string_view action) const
{
    // CSRF. A signed-in browser carries its cookies wherever a third-party page
    // sends it, and __Secure-AT is SameSite=None, so it rides along on a cross-site
    // POST as well. Something has to separate the user's own click on the consent
    // screen from someone else's page recording a consent in their name.
    //
    // That something is NOT the Origin header, however natural it looks here. A
    // reverse proxy in front of the sign-in host decides what reaches this function,
    // and the two ways of configuring it both leave Origin blind:
    //
    //     proxy_set_header Origin "https://$host";    # overwritten on every request
    //     proxy_set_header Origin $origin_or_host;    # kept when it is a URL
    //
    // With the first, Origin always reads as our own, whoever actually sent it. With
    // the second the browser's own Origin does arrive — but a request that carries
    // none, or one that is not a URL (the opaque "null" a sandboxed frame sends), is
    // given the host's own, and that is just the shape a forged request can take. A check against Origin
    // would pass for the attacker too: not bypassed, just blind.
    //
    // Origin is still read in do_token, but for another purpose: where the "web"
    // application is called without a secret and one is filled in for it, the Origin
    // has to be in that application's javascript_origins. That is a list match for
    // handing out a secret, not a defence against a forged request.
    //
    // What survives the proxy is the cookie jar. The consent screen mints a random
    // token, stores it in a SameSite=Strict __Host- cookie and echoes it in the form
    // body; here the two must match. A cross-site POST fails twice over: SameSite
    // keeps the cookie at home, and an attacker on another origin can neither read
    // our cookie to copy it into the body nor write one under the __Host- prefix.
    //
    // Sec-Fetch-Site comes on top where the browser sends it — it is not rewritten
    // by the proxy either, and it answers the question directly.
    const auto fetch_site = req.header("Sec-Fetch-Site");
    if (!fetch_site.empty() && fetch_site != "same-origin" && fetch_site != "none") {
        redirect_error(resp, redirect_err, 403, "access_denied",
                       "The request did not originate from the consent screen.");
        return false;
    }

    const auto token_cookie = req.cookie(kCookieConsentToken);

    const auto& token_form  = answer.consent_token;

    if (token_cookie.empty() || token_form.empty() || token_cookie != token_form) {
        // The two refusals mean different things and the difference is worth having
        // in the log: a missing half is usually our own doing — a consent screen on
        // another origin, a cookie dropped because the site is not served over TLS,
        // a remount between minting and submitting. Two halves that disagree is
        // someone else's request. The user is told the same thing either way; there
        // is nothing for them to act on, and nothing to hand an attacker.
        if (token_cookie.empty() || token_form.empty()) {
            log_.warn("[AuthServer] {} refused: token {} missing (client_id={})",
                      action, token_cookie.empty() ? "cookie" : "form field",
                      answer.client_id);
        } else {
            log_.warn("[AuthServer] {} refused: token mismatch (client_id={})",
                      action, answer.client_id);
        }

        redirect_error(resp, redirect_err, 403, "access_denied",
                       "The request did not originate from the consent screen.");
        return false;
    }

    return true;
}

// ─── do_consent ─────────────────────────────────────────────────────────────

void AuthServer::do_consent(const HttpRequest& req, HttpResponse& resp)
{
    const auto host = get_host(req);
    const auto* site = sites_.find(host);

    const std::string redirect_identifier = site ? site->oauth2.identifier : "";
    const std::string redirect_consent    = site ? site->oauth2.consent    : "";
    const std::string redirect_err        = site ? site->oauth2.error      : "";

    const auto answer = read_consent_answer(req, resp, redirect_err);
    if (!answer)
        return;

    const auto& client_id     = answer->client_id;
    const auto& redirect_uri  = answer->redirect_uri;
    const auto& scope         = answer->scope;
    const auto& state         = answer->state;
    const auto& access_type   = answer->access_type;
    const auto& code_challenge        = answer->code_challenge;
    const auto& code_challenge_method = answer->code_challenge_method;

    // Consent answers an authorization *code* request. Letting response_type through
    // unchecked would mean a client that asked for an implicit token, was sent to the
    // consent screen by prompt=consent, and came back here, silently receives a code
    // instead — a different grant than the one it asked for.
    if (answer->response_type != "code") {
        redirect_client_error(resp, redirect_uri, "unsupported_response_type",
                              "Consent applies to the authorization code flow.", state);
        return;
    }

    if (!access_type.empty() && access_type != "online" && access_type != "offline") {
        redirect_client_error(resp, redirect_uri, "invalid_request",
                              "Invalid access_type.", state);
        return;
    }

    // Checked again: the consent screen posts what it was given, and this is a
    // request of its own.
    if (const auto pkce = pkce_error(code_challenge, code_challenge_method); !pkce.empty()) {
        redirect_client_error(resp, redirect_uri, "invalid_request", pkce, state);
        return;
    }

    if (!from_consent_screen(req, resp, redirect_err, *answer, "consent"))
        return;

    // The original request, so that whichever page we send the browser to can
    // resume the flow where it left off.
    auto query = fmt::format("?client_id={}&response_type=code", url_encode(client_id));

    query += "&redirect_uri=" + url_encode(redirect_uri);
    if (!access_type.empty())
        query += "&access_type=" + url_encode(access_type);
    if (!scope.empty())
        query += "&scope=" + url_encode(scope);
    if (!state.empty())
        query += "&state=" + url_encode(state);
    if (!code_challenge.empty())
        query += "&code_challenge=" + url_encode(code_challenge) +
                 "&code_challenge_method=" + url_encode(code_challenge_method);

    // Same reasoning as in do_get: no invented fallback path, and no relative
    // location either — an empty oauth2.identifier would make redirect_login read
    // as "?client_id=…", which the browser resolves against /oauth2/consent and
    // lands back on this endpoint as a GET, i.e. a 404.
    const std::string redirect_login =
        redirect_identifier.empty() ? std::string() : redirect_identifier + query;
    const std::string consent_page =
        redirect_consent.empty() ? std::string() : redirect_consent + query;

    auto session = session_from_request(req);
    if (session.empty()) {
        // No session to consent with — sign in first, then come back.
        if (redirect_login.empty()) {
            redirect_client_error(resp, redirect_uri, "access_denied",
                                  "Not signed in.", state);
            return;
        }
        redirect(resp, redirect_login);
        return;
    }

    issue_authorization_code(req, resp, session, client_id, redirect_uri,
                             scope, state, access_type,
                             redirect_login, consent_page, redirect_err,
                             /* consent */ true, answer->max_age, /* silent */ false,
                             code_challenge);
}

// ─── do_deny ────────────────────────────────────────────────────────────────

void AuthServer::do_deny(const HttpRequest& req, HttpResponse& resp)
{
    const auto* site = sites_.find(get_host(req));
    const std::string redirect_err = site ? site->oauth2.error : "";

    const auto answer = read_consent_answer(req, resp, redirect_err);
    if (!answer)
        return;

    if (!from_consent_screen(req, resp, redirect_err, *answer, "deny"))
        return;

    // Nothing to record and nobody to identify: a refusal needs no session, and an
    // expired one must not turn "Deny" into a sign-in form. The rest of the request
    // (response_type, access_type, PKCE) describes a code that will not be issued.
    redirect_client_error(resp, answer->redirect_uri, "access_denied",
                          "The user denied the request.", answer->state);
}

// ─── issue_authorization_code ───────────────────────────────────────────────

void AuthServer::issue_authorization_code(const HttpRequest& req, HttpResponse& resp,
                                          const std::string& session,
                                          const std::string& client_id,
                                          const std::string& redirect_uri,
                                          const std::string& scope,
                                          const std::string& state,
                                          const std::string& access_type,
                                          const std::string& redirect_login,
                                          const std::string& redirect_consent,
                                          const std::string& redirect_error_uri,
                                          bool consent,
                                          const std::string& max_age,
                                          bool silent,
                                          const std::string& code_challenge)
{
    const auto agent = get_user_agent(req, "AuthServer/2.0");
    const auto host  = get_real_ip(req);

    // The challenge is the eleventh argument, and only when there is one: the
    // ten-argument call stays valid on a database that predates PKCE, so a
    // request without code_challenge works on either.
    auto sql = fmt::format("SELECT * FROM daemon.authorization_code({}, {}, {}, {}, {}, {}, {}, {}, {}, {}{});",
                           pq_quote_literal(session),
                           pq_quote_literal(client_id),
                           pq_quote_literal(redirect_uri),
                           scope.empty() ? "null" : pq_quote_literal(scope),
                           state.empty() ? "null" : pq_quote_literal(state),
                           access_type.empty() ? "null" : pq_quote_literal(access_type),
                           pq_quote_literal(agent),
                           pq_quote_literal(host),
                           consent ? "true" : "false",
                           max_age.empty() ? "null" : pq_quote_literal(max_age),
                           code_challenge.empty() ? "" : ", " + pq_quote_literal(code_challenge));

    resp.set_deferred(true);
    auto conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);

    // Everything the callback needs, by value — the request is gone by then.
    auto* self = this;
    auto login = redirect_login;
    auto consent_page = redirect_consent;
    auto err_uri = redirect_error_uri;
    auto target = redirect_uri;
    auto req_state = state;

    // quiet: the statement carries the user's session code.
    pool_.execute(std::move(sql),
        // on_result
        [self, conn, target, login, consent_page, err_uri, req_state, silent](std::vector<PgResult> results) {
            HttpResponse r;

            if (results.empty() || !results[0].ok()) {
                // The server's own text does not go into the redirect. It ends up in
                // the address bar, the Referer of whatever the page loads next, and
                // the browser history — and a PostgreSQL message names schemas,
                // functions and sometimes values. The log is where it belongs.
                if (self)
                    self->log_.error("[AuthServer] authorization_code: {}",
                                     results.empty() ? "no results"
                                                     : results[0].error_message());
                redirect_error(r, err_uri, 500, "server_error",
                               "The authorization server could not complete the request.");
                conn->send_response(r);
                return;
            }

            try {
                auto result_json = nlohmann::json::parse(results[0].value(0, 0));

                if (result_json.contains("error")) {
                    auto& err_obj = result_json["error"];
                    int code = err_obj.value("code", 400);
                    auto error = err_obj.value("error", "invalid_request");
                    auto message = err_obj.value("message", "Invalid request.");
                    // ParseMessage already answers with a three-digit code; this
                    // divided one that never arrives.

                    if (code < 0) code = 400;

                    // A public client asked for a code without code_challenge, and
                    // the database requires one. RFC 7636 §4.4.1 sends this
                    // invalid_request to the client's redirect_uri (RFC 6749
                    // §4.1.2.1), which was validated before the statement was
                    // built — not to the site's error page. The database names the
                    // cause in `reason`; a database that predates it leaves the
                    // field out, and the request takes the route below as before.
                    if (code == 400 && error == "invalid_request" &&
                        json_string(err_obj, "reason") == "pkce_required") {
                        redirect_client_error(r, target, "invalid_request",
                                              "code_challenge is required for this client.",
                                              req_state);
                        conn->send_response(r);
                        return;
                    }

                    // prompt=none forbids a screen, so every outcome goes to the
                    // client on its own redirect_uri — not only the three that have
                    // a screen to skip. OpenID Connect Core §3.1.2.6 asks for this
                    // once client_id and redirect_uri have been validated, and they
                    // were, before this statement was ever built. Without it a
                    // silent refresh in a hidden iframe loaded our error page and
                    // hung until the relying party timed out — the one outcome
                    // prompt=none exists to prevent.
                    //
                    // Written as a fall-through rather than as cases, so that a new
                    // error code in daemon.authorization_code cannot reopen it.
                    //
                    // The database's own message is not passed on: it names schemas,
                    // functions and sometimes values, and this text ends up in the
                    // client's address bar. Same policy as the failed-statement branch at the
                    // top of this callback.
                    if (silent) {
                        std::string_view client_error = error;
                        std::string_view desc =
                            "The authorization request could not be completed.";

                        if (error == "login_required") {
                            desc = "The session is older than the requested max_age.";
                        } else if (error == "access_denied") {
                            // Silently, a session that did not hold up is
                            // indistinguishable from no session at all, and the
                            // answer is the same: send the user to sign in.
                            // access_denied would say the user refused, which is
                            // not what happened.
                            client_error = "login_required";
                            desc = "The user is not signed in.";
                        } else if (error == "consent_required") {
                            desc = "The user has not granted this client access.";
                        }

                        redirect_client_error(r, target, client_error, desc, req_state);
                        conn->send_response(r);
                        return;
                    }

                    // The relying party asked for a fresher sign-in than this
                    // session can offer. Sending it to the login page is what
                    // satisfies the request; an error page would only tell the user
                    // something went wrong when nothing did.
                    if (error == "login_required" && !login.empty()) {
                        redirect(r, login);
                        conn->send_response(r);
                        return;
                    }

                    // The session did not hold up — ask the user to sign in again
                    // rather than showing an error page.
                    if (error == "access_denied" && !login.empty()) {
                        redirect(r, login);
                        conn->send_response(r);
                        return;
                    }

                    // The user has not granted this client access. That is a
                    // question, not a failure: show the consent screen. Where the
                    // site has none configured the question cannot be put, and the
                    // client is told so on its own redirect_uri rather than the
                    // user landing on our error page over someone else's problem.
                    if (error == "consent_required") {
                        if (consent_page.empty()) {
                            redirect_client_error(r, target, "consent_required",
                                                  "This server has no consent screen configured.",
                                                  req_state);
                        } else {
                            redirect(r, consent_page);
                        }
                        conn->send_response(r);
                        return;
                    }

                    redirect_error(r, err_uri, code, error, message);
                    conn->send_response(r);
                    return;
                }

                auto code  = json_string(result_json, "code");
                auto state = json_string(result_json, "state");

                if (code.empty()) {
                    redirect_error(r, err_uri, 500, "server_error",
                                   "Authorization code was not issued.");
                    conn->send_response(r);
                    return;
                }

                auto location = target;
                location += (location.find('?') == std::string::npos) ? '?' : '&';
                location += "code=" + url_encode(code);
                if (!state.empty())
                    location += "&state=" + url_encode(state);

                redirect(r, location);

            } catch (const std::exception& e) {
                if (self)
                    self->log_.error("[AuthServer] authorization_code: unparsable "
                                     "result: {}", e.what());
                redirect_error(r, err_uri, 500, "server_error",
                               "The authorization server could not complete the request.");
            }

            conn->send_response(r);
        },
        // on_exception
        [self, conn, err_uri](std::string_view error) {
            HttpResponse r;
            if (self)
                self->log_.error("[AuthServer] authorization_code: {}", error);
            redirect_error(r, err_uri, 500, "server_error",
                           "The authorization server could not complete the request.");
            conn->send_response(r);
        },
        /*quiet=*/true);
}

// ─── do_identifier ──────────────────────────────────────────────────────────

void AuthServer::do_identifier(const HttpRequest& req, HttpResponse& resp)
{
    auto json = content_to_json(req);
    StringParams params(json);
    const auto identifier = params.get("value");

    if (!params.ok()) {
        reply_oauth2_error(resp, HttpStatus::bad_request,
                           "invalid_request", params.message());
        return;
    }

    if (identifier.empty()) {
        reply_oauth2_error(resp, HttpStatus::bad_request,
                           "invalid_request", "Invalid request.");
        return;
    }

    // Check authorization: Bearer JWT, Session+Secret headers, or Cookie
    const auto auth_header = req.header("Authorization");
    std::string auth_token;

    // Whether the module is vouching for this call with its own token. If the
    // server rejects that token we must drop it, or every later request repeats
    // the failure until its nominal life runs out.
    bool anonymous = false;

    JwtKeyResolver key_resolver = [this](std::string_view kid, std::string_view provider) {
        return get_public_key(kid, provider);
    };

    if (!auth_header.empty()) {
        // Priority 1: Authorization Bearer header
        auto auth = parse_authorization(auth_header);

        if (auth.schema != Authorization::Schema::bearer) {
            reply_oauth2_error(resp, HttpStatus::unauthorized,
                               "unauthorized", "Unauthorized.");
            return;
        }

        try {
            verify_jwt(auth.token, providers_, key_resolver);
        } catch (const JwtExpiredError&) {
            reply_oauth2_error(resp, HttpStatus::forbidden,
                               "forbidden", "Token expired.");
            return;
        } catch (const JwtVerificationError& e) {
            reply_oauth2_error(resp, HttpStatus::bad_request,
                               "invalid_request", e.what());
            return;
        } catch (const std::exception& e) {
            reply_oauth2_error(resp, HttpStatus::bad_request,
                               "invalid_request", e.what());
            return;
        }

        auth_token = std::move(auth.token);
    } else {
        // Priority 2: Session + Secret headers (inter-service auth)
        const auto session_id = req.header("Session");
        const auto secret     = req.header("Secret");

        if (!session_id.empty() && !secret.empty()) {
            auth_token = session_id;
        } else {
            // Priority 3: Cookie-based token (user or service, selected by X-Auth-Context)
            auto context = req.header("X-Auth-Context");
            bool is_service = (context == "service");
            auto cookie_token = req.cookie(is_service ? kCookieSAT : kCookieAT);

            if (cookie_token.empty()) {
                // Nothing presented at all. This is the login and registration
                // screens asking whether an identifier is taken, before anyone has
                // signed in — there is no user credential to offer yet, and a page
                // cannot hold a client credential either: RFC 6749 §2.1 makes a
                // browser-based application a public client, and §4.4 reserves the
                // client credentials grant to confidential ones. So the module,
                // which is a confidential client, asks on its own behalf.
                //
                // The endpoint is therefore anonymous by design rather than by
                // accident. Anyone could already reach it — the page used to mint a
                // service token first, and nothing stopped another caller doing the
                // same — so no new capability appears here. What does disappear is
                // the cost of a probe and the trail it left: minting a token wrote
                // rows to db.session and db.token, and an anonymous POST writes
                // nothing. Rate-limiting this route is now the only control over
                // enumeration; see README, Deployment.
                if (!service_token_.valid()) {
                    reply_oauth2_error(resp, HttpStatus::service_unavailable,
                                       "temporarily_unavailable",
                                       "The service account is not available.");
                    return;
                }

                auth_token = service_token_.token();
                anonymous  = true;

            } else {
                // A cookie was presented, so it has to hold up. This verification
                // belongs to the cookie alone: running it on the anonymous path
                // would hand verify_jwt an empty string, and the module's own token
                // — already in auth_token above — needs no checking by us.
                try {
                    verify_jwt(cookie_token, providers_, key_resolver);
                } catch (const JwtExpiredError&) {
                    reply_oauth2_error(resp, HttpStatus::forbidden,
                                       "forbidden", "Token expired.");
                    return;
                } catch (const JwtVerificationError& e) {
                    reply_oauth2_error(resp, HttpStatus::unauthorized,
                                       "unauthorized", "Unauthorized.");
                    return;
                } catch (const std::exception& e) {
                    reply_oauth2_error(resp, HttpStatus::unauthorized,
                                       "unauthorized", "Unauthorized.");
                    return;
                }

                auth_token = std::move(cookie_token);
            }
        }
    }

    auto sql = fmt::format("SELECT * FROM daemon.identifier({}, {});",
                           pq_quote_literal(auth_token),
                           pq_quote_literal(identifier));

    resp.set_deferred(true);
    auto conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);

    // quiet: the statement carries a bearer token — the caller's or the module's.
    // PgPool logs statement text, and a dedicated postgres.log keeps it at debug
    // by design; a token has no business being in either.
    pool_.execute(std::move(sql),
        // on_result
        [this, conn, anonymous](std::vector<PgResult> results) {
            HttpResponse r;

            if (results.empty() || !results[0].ok()
                || results[0].rows() == 0 || results[0].columns() == 0) {
                auto msg = results.empty() ? "no results"
                                           : results[0].error_message();
                reply_error(r, HttpStatus::internal_server_error, msg);
                conn->send_response(r);
                return;
            }

            const char* val = results[0].value(0, 0);
            const std::string body = val ? val : "";

            // daemon.identifier catches its own exceptions and answers with an
            // error object over a *successful* query — a rejected token included.
            // Passing that through as 200 would have the caller read {"error":…}
            // as a result: `data.id !== null` is true for an absent id, so the
            // registration screen would report every address as taken.
            bool failed = false;
            try {
                auto j = nlohmann::json::parse(body);
                failed = j.contains("error");
            } catch (...) {
                failed = true;
            }

            if (failed) {
                if (anonymous) {
                    // Most likely our own token: drop it so the next heartbeat
                    // fetches a new one instead of repeating this for its whole life.
                    service_token_.invalidate();
                    log_.warn("[AuthServer] identifier: service token rejected, dropped");
                    reply_oauth2_error(r, HttpStatus::service_unavailable,
                                       "temporarily_unavailable",
                                       "The service account is not available.");
                } else {
                    r.set_status(HttpStatus::bad_request)
                     .set_body(body, "application/json");
                }
                conn->send_response(r);
                return;
            }

            r.set_status(HttpStatus::ok)
             .set_body(body, "application/json");
            conn->send_response(r);
        },
        // on_exception
        [conn](std::string_view error) {
            HttpResponse r;
            reply_error(r, HttpStatus::internal_server_error, error);
            conn->send_response(r);
        },
        /*quiet=*/true);
}

// ─── External providers ─────────────────────────────────────────────────────

void AuthServer::login(std::shared_ptr<DeferredResponse> deferred,
                       const ProviderReturn& route,
                       const std::string& redir,
                       const std::string& redir_error,
                       const std::string& agent,
                       const std::string& host,
                       const std::string& origin,
                       const nlohmann::json& token_json)
{
    // Extract hostname from origin (e.g., "https://example.com" → "example.com")
    std::string hostname;
    auto scheme_end = origin.find("://");
    hostname = (scheme_end != std::string::npos)
             ? origin.substr(scheme_end + 3) : origin;

    try {
        const auto token_type = token_json.value("token_type", "");
        const auto id_token   = token_json.value("id_token", "");

        auto auth = parse_authorization(token_type + " " + id_token);

        if (auth.schema != Authorization::Schema::bearer) {
            HttpResponse r;
            redirect_error(r, redir_error, 401, "unauthorized_client",
                           "Invalid token type.");
            deferred->respond(r);
            return;
        }

        JwtKeyResolver key_resolver = [this](std::string_view kid, std::string_view provider) {
            return get_public_key(kid, provider);
        };

        std::string clean_token;
        try {
            clean_token = verify_and_resign_jwt(auth.token, providers_, key_resolver);
        } catch (const JwtExpiredError& e) {
            // 401, not 403. RFC 6750 §3.1 gives invalid_token to a token that is
            // "expired, revoked, malformed, or invalid for any other reason" and asks
            // for 401 — the caller was not authenticated and can fix that by
            // presenting a good token. 403 says the token was understood and the
            // answer is still no, which tells a client to stop rather than refresh.
            //
            // The reason stays in the log. It names the issuer, the key id and the
            // times involved, and the caller puts error_description in a redirect —
            // where it reaches the address bar, the Referer of whatever loads next,
            // and the browser history.
            log_.warn("[AuthServer] token expired: {}", shown(e.what()));
            HttpResponse r;
            redirect_error(r, redir_error, 401, "invalid_token",
                           "The access token has expired.");
            deferred->respond(r);
            return;
        } catch (const JwtVerificationError& e) {
            log_.warn("[AuthServer] token verification failed: {}", shown(e.what()));
            HttpResponse r;
            redirect_error(r, redir_error, 401, "invalid_token",
                           "The access token could not be verified.");
            deferred->respond(r);
            return;
        } catch (const std::exception& e) {
            // A token that is not a token at all: jwt-cpp's own decode throws before
            // verify_jwt reaches any of its typed errors, so a value with the wrong
            // number of segments or broken base64 lands here. RFC 6750 §3.1 counts
            // "malformed" among the reasons for invalid_token and asks for 401 —
            // 400 called a rejected token a malformed request, which it is not.
            log_.warn("[AuthServer] token rejected: {}", shown(e.what()));
            HttpResponse r;
            redirect_error(r, redir_error, 401, "invalid_token",
                           "The access token is malformed.");
            deferred->respond(r);
            return;
        }

        auto sql = fmt::format("SELECT * FROM daemon.login({}, {}, {}, {});",
                               pq_quote_literal(clean_token),
                               pq_quote_literal(agent),
                               pq_quote_literal(host),
                               pq_quote_literal(origin));

        // quiet: the statement carries the provider's JWT.
        pool_.execute(std::move(sql),
            // on_result
            [this, deferred, route, redir, redir_error, hostname](std::vector<PgResult> results) {
                HttpResponse r;

                if (results.empty() || !results[0].ok()) {
                    // The server's text goes to the log, not into the redirect:
                    // error_description reaches the address bar and the history.
                    log_.error("[AuthServer] login: {}",
                               results.empty() ? std::string("no results")
                                               : shown(results[0].error_message()));
                    redirect_error(r, redir_error, 500, "server_error", kServerFailure);
                    deferred->respond(r);
                    return;
                }

                auto body = results[0].value(0, 0);

                try {
                    auto payload = nlohmann::json::parse(body);

                    // Check for error
                    std::string error_message, error_id;
                    int error_code = check_pg_error(body, error_message, error_id);
                    if (error_code != 0) {
                        auto status = error_code_to_status(error_code);
                        switch (status) {
                        case HttpStatus::unauthorized:
                            // Not unauthorized_client, which RFC 6749 §4.1.2.1 gives
                            // one meaning — this client may not request an
                            // authorization code — and which a 401 here almost never
                            // is. It is a token, or an account: and those want
                            // opposite things from the caller. A bad token is worth
                            // refreshing; a locked account is not, and telling a
                            // client to refresh against one earns a retry loop.
                            //
                            // ERR-401-008 is TokenExpired. Everything else in that
                            // group is about the user — wrong password, locked,
                            // expired password, temporarily locked — where
                            // access_denied is the honest answer.
                            if (error_id == "ERR-401-008")
                                redirect_error(r, redir_error, 401, "invalid_token",
                                               error_message);
                            else
                                redirect_error(r, redir_error, 401, "access_denied",
                                               error_message);
                            break;
                        case HttpStatus::forbidden:
                            redirect_error(r, redir_error, 403, "access_denied", error_message);
                            break;
                        case HttpStatus::internal_server_error:
                            // Not error_message. The others carry a catalogue text —
                            // curated, localised, written to be read by whoever hit
                            // the error. This one carries whatever ParseMessage made
                            // of an arbitrary exception, which names schemas,
                            // functions and sometimes values, and error_description
                            // ends up in the address bar and the browser history.
                            log_.error("[AuthServer] login: {}", shown(error_message));
                            redirect_error(r, redir_error, 500, "server_error", kServerFailure);
                            break;
                        case HttpStatus::bad_request:
                            if (error_id == "ERR-400-075" || error_id == "ERR-400-076") {
                                const bool missing = error_id == "ERR-400-075";
                                const auto description = missing
                                    ? "A confirmed phone number is required."
                                    : "The phone number conflicts with an existing account.";
                                if (const auto request = provider_request(
                                        route.request_cookie, route.login_state, providers_)) {
                                    redirect_client_error(r, request->redirect_uri,
                                        missing ? "phone_not_confirmed" : "phone_conflict",
                                        description, request->state);
                                } else {
                                    redirect_error(r, redir_error, 400, "invalid_request", description);
                                }
                                break;
                            }
                            [[fallthrough]];
                        default:
                            redirect_error(r, redir_error, 400, "invalid_request", error_message);
                            break;
                        }
                        deferred->respond(r);
                        return;
                    }

                    // Success: set cookies and redirect
                    auto access_token  = json_string(payload, "access_token");
                    auto refresh_token = json_string(payload, "refresh_token");
                    auto session       = json_string(payload, "session");
                    auto token_type    = json_string(payload, "token_type");
                    auto expires_in    = json_string(payload, "expires_in");
                    auto state         = json_string(payload, "state");

                    set_secure_cookies(r, access_token, refresh_token, session, "");
                    // The state cookie has done its job the moment the return was verified;
                    // clear it on the way out so a captured code+state cannot be replayed
                    // inside its 10-minute window. Single-use codes already backstop this
                    // (a replay answers invalid_grant); this is the cheaper outer layer.
                    r.set_cookie(kCookieOAuthState, "", "/", -1, true, "Lax", true);

                    // Build redirect with token info in fragment
                    auto redirect_url = redir + "#access_token=" + access_token;
                    if (!refresh_token.empty())
                        redirect_url += "&refresh_token=" + url_encode(refresh_token);
                    redirect_url += "&token_type=" + token_type;
                    redirect_url += "&expires_in=" + expires_in;
                    redirect_url += "&session=" + session;
                    if (!state.empty())
                        redirect_url += "&state=" + url_encode(state);

                    redirect(r, redirect_url);

                } catch (const std::exception& e) {
                    // The answer holds the issued tokens, and what() of a parse
                    // error quotes it: the kind of failure is logged, not the text.
                    log_.error("[AuthServer] login: processing the answer failed ({})",
                               failure_shown(e));
                    redirect_error(r, redir_error, 500, "server_error", kServerFailure);
                }

                deferred->respond(r);
            },
            // on_exception
            [this, deferred, redir_error](std::string_view error) {
                log_.error("[AuthServer] login: {}", shown(error));
                HttpResponse r;
                redirect_error(r, redir_error, 503, "temporarily_unavailable",
                               "Temporarily unavailable.");
                deferred->respond(r);
            },
            /*quiet=*/true);

    } catch (const std::exception& e) {
        log_.error("[AuthServer] login: {}", failure_shown(e));
        HttpResponse r;
        redirect_error(r, redir_error, 500, "server_error", kServerFailure);
        deferred->respond(r);
    }
}

void AuthServer::fetch_access_token(std::shared_ptr<HttpConnection> conn,
                                    const OAuthApp& app,
                                    std::string_view code,
                                    const std::string& origin,
                                    const std::string& redir,
                                    const std::string& redir_error,
                                    const std::string& agent,
                                    const std::string& host,
                                    const ProviderReturn& route)
{
    if (app.token_uri.empty()) {
        HttpResponse r;
        if (!route.request_cookie.empty())
            clear_request_cookie(r);
        redirect_error(r, redir_error, 400, "invalid_request",
                       "Parameter \"token_uri\" not found in provider configuration.");
        conn->send_response(r);
        return;
    }

    auto token_uri = app.token_uri;
    if (!token_uri.empty() && token_uri[0] == '/') {
        token_uri = origin + token_uri;
    }

    auto post_body = fmt::format(
        "client_id={}&client_secret={}&grant_type=authorization_code&code={}&redirect_uri={}",
        url_encode(app.client_id),
        url_encode(app.client_secret),
        url_encode(code),
        url_encode(origin + "/oauth2/code/" + app.provider));

    auto provider_name = app.provider;

    // 2b — one safety timer for the whole deferred chain (this exchange, the userinfo
    // fetch a provider without an id_token hands off to, and the daemon.login query at
    // the end). It fires a refusal only if none of those steps ever answers; the first
    // real answer through DeferredResponse::respond() disarms it. It tracks whether a
    // branch has answered, not the connection's state: the old closed() guard confused
    // the two and rested on "a deferred response carries Connection: close", false for a
    // keep-alive request (the OAuth callback's default), so the 504 fired into a live
    // connection 65 s after a SUCCESSFUL login. Full reasoning in DeferredResponse.
    auto deferred = DeferredResponse::arm(conn, loop_, kDeferredSafetyWindow,
        [this, redir_error](HttpResponse& r) {
            redirect_error(r, redir_error, 504, "server_error",
                           "The sign-in did not complete in time. Please start again.");
        },
        !route.request_cookie.empty() ? clear_request_cookie : DeferredResponse::Finisher());

    auto endpoint = endpoint_shown(token_uri);

    fetch_.post(token_uri, post_body,
        {{"Content-Type", "application/x-www-form-urlencoded"}},
        // on_done
        [this, deferred, route, redir, redir_error, provider_name, endpoint, agent, host,
         origin](FetchResponse resp) {
            // Extract hostname from origin for cookie domain
            std::string hostname;
            auto scheme_end = origin.find("://");
            hostname = (scheme_end != std::string::npos)
                     ? origin.substr(scheme_end + 3) : origin;

            if (resp.status_code == 200) {
                try {
                    auto json = nlohmann::json::parse(resp.body);

                    // By what the provider answered, not by its name. A provider
                    // that returns an id_token is verified and re-signed the way
                    // Google is; one that returns none but has a userinfo
                    // endpoint configured is asked for the profile instead. Our
                    // own token endpoint returns neither and falls through to
                    // the cookies below, which is what it did before.
                    const auto* userinfo_app = providers_.find(provider_name, WEB_APP);

                    // By the value, not by the key. contains() is true for
                    // "id_token": null and for a number, and both would take
                    // this branch and end it — value() raises on the type, an
                    // empty one fails the bearer parse — instead of falling
                    // through to userinfo, which is where such a provider is
                    // meant to go.
                    const auto id_token = json.find("id_token");
                    const bool has_id_token = id_token != json.end()
                                           && id_token->is_string()
                                           && !id_token->get<std::string>().empty();

                    if (has_id_token) {
                        login(deferred, route, redir, redir_error, agent, host, origin, json);
                    } else if (userinfo_app && !userinfo_app->userinfo_uri.empty()) {
                        fetch_userinfo(deferred, route, provider_name,
                                       json.value("access_token", ""),
                                       redir, redir_error, agent, host, origin);
                    } else {
                        // Non-Google provider: set cookies + redirect directly
                        HttpResponse r;

                        auto access_token  = json_string(json, "access_token");
                        auto refresh_token = json_string(json, "refresh_token");
                        auto session       = json_string(json, "session");
                        auto token_type    = json_string(json, "token_type");
                        auto expires_in    = json_string(json, "expires_in");
                        auto state         = json_string(json, "state");

                        set_secure_cookies(r, access_token, refresh_token, session, "");
                        // The state cookie has done its job the moment the return was verified;
                        // clear it on the way out so a captured code+state cannot be replayed
                        // inside its 10-minute window. Single-use codes already backstop this
                        // (a replay answers invalid_grant); this is the cheaper outer layer.
                        r.set_cookie(kCookieOAuthState, "", "/", -1, true, "Lax", true);

                        auto redirect_url = redir + "#access_token=" + access_token;
                        if (!refresh_token.empty())
                            redirect_url += "&refresh_token=" + url_encode(refresh_token);
                        redirect_url += "&token_type=" + token_type;
                        redirect_url += "&expires_in=" + expires_in;
                        redirect_url += "&session=" + session;
                        if (!state.empty())
                            redirect_url += "&state=" + url_encode(state);

                        redirect(r, redirect_url);
                        deferred->respond(r);
                    }
                } catch (const std::exception& e) {
                    // error_description lands in the address bar, and what() of a
                    // parse error quotes the answer: a fixed text goes to the
                    // client, the kind of failure to the log.
                    log_.error("[AuthServer] token exchange {}: processing the answer "
                               "failed ({})", provider_name, failure_shown(e));
                    HttpResponse r;
                    redirect_error(r, redir_error, 500, "server_error", kServerFailure);
                    deferred->respond(r);
                }
            } else {
                // The provider refused the exchange. Its status is passed on, and
                // its error only when it is a code RFC 6749 §5.2 defines;
                // error_description and any other text are the provider's own and
                // reach neither the redirect nor the log.
                std::string error = "server_error";
                const char* kind = "no error code, sent as";
                try {
                    const auto json = nlohmann::json::parse(resp.body);
                    const auto it = json.is_object() ? json.find("error") : json.end();
                    if (it != json.end() && it->is_string()) {
                        if (is_token_error_code(it->get_ref<const std::string&>())) {
                            error = it->get<std::string>();
                            kind = "error";
                        } else {
                            kind = "an error code outside RFC 6749, sent as";
                        }
                    }
                } catch (const std::exception&) {}

                log_.warn("[AuthServer] token exchange {}: {} answered {} ({} bytes, "
                          "{} {})", provider_name, endpoint, resp.status_code,
                          resp.body.size(), kind, error);
                HttpResponse r;
                redirect_error(r, redir_error, resp.status_code, error,
                               "Token exchange failed.");
                deferred->respond(r);
            }
        },
        // on_error
        [this, deferred, redir_error, provider_name, endpoint](std::string_view error) {
            log_.error("[AuthServer] token exchange {}: request to {} failed: {}",
                       provider_name, endpoint, shown(error));
            HttpResponse r;
            redirect_error(r, redir_error, 500, "server_error",
                           "The identity provider could not be reached.");
            deferred->respond(r);
        });
}

namespace {

// A provider names its fields as it likes, and types them as it likes: Yandex
// sends the user id as a string, another may send a number. nlohmann's value()
// throws on the mismatch, and a login that answers 500 because an id arrived
// unquoted is a bad way to learn that. Read whatever is there as text.
std::string claim_as_string(const nlohmann::json& obj, const std::string& key)
{
    auto it = obj.find(key);
    if (it == obj.end() || it->is_null())
        return {};
    if (it->is_string())
        return it->get<std::string>();
    // Unsigned first: is_number_integer() is true for both, and reading an
    // unsigned id past INT64_MAX as int64 turns it negative.
    if (it->is_number_unsigned())
        return std::to_string(it->get<std::uint64_t>());
    if (it->is_number_integer())
        return std::to_string(it->get<std::int64_t>());
    return {};
}

} // namespace

// A provider that issues no id_token: the profile comes from a userinfo
// endpoint as plain JSON, and is signed here into the JWT that daemon.login
// accepts. Claim names are not touched — the database maps them per provider.
//
// The audience check is the whole reason this can be done at all. An access
// token is a bearer token: the provider hands the same kind to every client it
// has, and its userinfo endpoint answers to all of them. Without checking who
// the token was issued to, anyone holding a token from any other application of
// the same provider signs in here as that provider's user. An id_token settles
// this with its aud claim; here the answer has to say it, and we have to look.

void AuthServer::fetch_userinfo(std::shared_ptr<DeferredResponse> deferred,
                                const ProviderReturn& route,
                                const std::string& provider_name,
                                const std::string& access_token,
                                const std::string& redir,
                                const std::string& redir_error,
                                const std::string& agent,
                                const std::string& host,
                                const std::string& origin)
{
    const auto* app = providers_.find(provider_name, WEB_APP);

    if (!app || app->userinfo_uri.empty() || app->userinfo_audience.empty()) {
        // Refusing rather than skipping the check: a provider configured with a
        // userinfo endpoint and no field naming its audience cannot be verified,
        // and signing someone in on an unverifiable token is the failure this
        // whole path exists to avoid.
        log_.error("[AuthServer] userinfo: provider \"{}\" is configured without "
                   "userinfo_uri or userinfo_audience", provider_name);
        HttpResponse r;
        redirect_error(r, redir_error, 500, "server_error",
                       "The authorization server could not complete the request.");
        deferred->respond(r);
        return;
    }

    if (access_token.empty()) {
        HttpResponse r;
        redirect_error(r, redir_error, 401, "invalid_token",
                       "The provider returned no access token.");
        deferred->respond(r);
        return;
    }

    const auto uri       = app->userinfo_uri;
    const auto audience  = app->userinfo_audience;
    const auto subject   = app->userinfo_subject.empty() ? std::string("sub")
                                                         : app->userinfo_subject;
    const auto client_id = app->client_id;

    fetch_.get(uri,
        {{"Authorization", app->userinfo_scheme + " " + access_token}},
        // on_done
        [this, deferred, route, redir, redir_error, provider_name, agent, host, origin,
         audience, subject, client_id, endpoint = endpoint_shown(uri)](FetchResponse resp) {
            HttpResponse r;

            if (resp.status_code != 200) {
                // The provider says the token is not good, and its reason is
                // its own business: it names an endpoint and a client that the
                // end user has nothing to do with, and error_description ends
                // up in the address bar.
                // Only the fact is logged: the body is the provider's text.
                log_.warn("[AuthServer] userinfo {}: {} answered {} ({} bytes)",
                          provider_name, endpoint, resp.status_code, resp.body.size());
                redirect_error(r, redir_error, 401, "invalid_token",
                               "The provider rejected the access token.");
                deferred->respond(r);
                return;
            }

            try {
                auto profile = nlohmann::json::parse(resp.body);

                if (!profile.is_object())
                    throw std::runtime_error("userinfo answer is not an object");

                const auto issued_to = claim_as_string(profile, audience);

                // RFC 6750 §3.1 names a token issued to another client among the
                // reasons for invalid_token, and asks for 401.
                if (issued_to.empty() || issued_to != client_id) {
                    // Two causes, told apart: a configuration that names a field
                    // the answer does not carry, and a token of another client.
                    // The value itself is the provider's and is not written.
                    if (issued_to.empty())
                        log_.warn("[AuthServer] userinfo {}: the answer has no usable "
                                  "\"{}\" field", provider_name, shown(audience));
                    else
                        log_.warn("[AuthServer] userinfo {}: the \"{}\" field does "
                                  "not match this application (client_id \"{}\")",
                                  provider_name, shown(audience), shown(client_id));
                    redirect_error(r, redir_error, 401, "invalid_token",
                                   "The access token was issued to another application.");
                    deferred->respond(r);
                    return;
                }

                const auto sub = claim_as_string(profile, subject);

                if (sub.empty()) {
                    // Without it there is nothing to key the local identity by,
                    // and every login through this provider would be a new
                    // account — or, worse, the same one.
                    log_.error("[AuthServer] userinfo {}: no \"{}\" in the answer",
                               provider_name, subject);
                    redirect_error(r, redir_error, 500, "server_error",
                                   "The authorization server could not complete the request.");
                    deferred->respond(r);
                    return;
                }

                // Re-found because a SIGHUP between the request and this
                // answer reloads providers_ and invalidates the pointer. Which
                // is also why it is compared: the check above was made against
                // the client_id captured before the request, and signing with
                // an audience nobody checked would leave the whole point of
                // that check behind.
                const auto* app = providers_.find(provider_name, WEB_APP);
                if (!app)
                    throw std::runtime_error("provider went away: " + provider_name);

                if (app->client_id != client_id)
                    throw std::runtime_error("provider was reconfigured mid-request: "
                                             + provider_name);

                auto token = sign_claims_jwt(*app, resp.body, sub);

                login(deferred, route, redir, redir_error, agent, host, origin,
                      nlohmann::json{{"token_type", "Bearer"}, {"id_token", token}});

            } catch (const nlohmann::json::exception& e) {
                // A JSON failure while reading or using the answer; what() quotes the
                // text, so the kind and id are logged instead.
                log_.error("[AuthServer] userinfo {}: processing the answer failed "
                           "(json {})", provider_name, json_failure(e));
                redirect_error(r, redir_error, 500, "server_error",
                               "The authorization server could not complete the request.");
                deferred->respond(r);
            } catch (const std::exception& e) {
                log_.error("[AuthServer] userinfo {}: {}", provider_name, shown(e.what()));
                redirect_error(r, redir_error, 500, "server_error",
                               "The authorization server could not complete the request.");
                deferred->respond(r);
            }
        },
        // on_error
        [this, deferred, redir_error, provider_name,
         endpoint = endpoint_shown(uri)](std::string_view error) {
            log_.error("[AuthServer] userinfo {}: request to {} failed: {}",
                       provider_name, endpoint, shown(error));
            HttpResponse r;
            redirect_error(r, redir_error, 500, "server_error",
                           "The identity provider could not be reached.");
            deferred->respond(r);
        });
}

void AuthServer::fetch_certs(const std::string& provider_name,
                             const std::string& cert_uri)
{
    if (cert_uri.empty())
        return;

    auto& cache = key_cache_[provider_name];
    cache.status = ProviderKeyCache::Status::fetching;
    cache.status_time = std::chrono::system_clock::now();

    fetch_.get(cert_uri, {},
        // on_done
        [this, provider_name](FetchResponse resp) {
            auto& cache = key_cache_[provider_name];
            if (resp.status_code == 200) {
                try {
                    auto json = nlohmann::json::parse(resp.body);

                    cache.keys.clear();

                    // Google JWKS format: {"keys":[{"kid":"...","n":"...","e":"...", ...}]}
                    // or simple format: {"kid":"PEM", ...}
                    if (json.contains("keys") && json["keys"].is_array()) {
                        for (const auto& key : json["keys"]) {
                            if (key.contains("kid")) {
                                auto kid = key["kid"].get<std::string>();
                                // Store raw JSON for the key — jwt-cpp can parse JWK
                                cache.keys[kid] = key.dump();
                            }
                        }
                    } else {
                        // Simple kid → PEM mapping
                        for (auto& [kid, pem] : json.items()) {
                            cache.keys[kid] = pem.get<std::string>();
                        }
                    }

                    cache.status = ProviderKeyCache::Status::success;
                    cache.status_time = std::chrono::system_clock::now();
                } catch (const std::exception&) {
                    cache.status = ProviderKeyCache::Status::failed;
                    cache.status_time = std::chrono::system_clock::now();
                }
            } else {
                cache.status = ProviderKeyCache::Status::failed;
                cache.status_time = std::chrono::system_clock::now();
            }
        },
        // on_error
        [this, provider_name](std::string_view /*error*/) {
            auto& cache = key_cache_[provider_name];
            cache.status = ProviderKeyCache::Status::failed;
            cache.status_time = std::chrono::system_clock::now();
            // Retry sooner
            next_heartbeat_ = std::chrono::system_clock::now() + kRetryInterval;
        });
}

void AuthServer::fetch_providers()
{
    for (const auto& app : providers_.apps()) {
        if (app.name == WEB_APP && !app.cert_uri.empty()) {
            auto it = key_cache_.find(app.provider);
            if (it == key_cache_.end() ||
                it->second.status == ProviderKeyCache::Status::unknown)
            {
                fetch_certs(app.provider, app.cert_uri);
            }
        }
    }
}

void AuthServer::check_providers()
{
    for (auto& [name, cache] : key_cache_) {
        if (cache.status != ProviderKeyCache::Status::unknown) {
            cache.status = ProviderKeyCache::Status::unknown;
            cache.status_time = std::chrono::system_clock::now();
        }
    }
}

} // namespace apostol

#endif // WITH_POSTGRESQL && WITH_SSL
