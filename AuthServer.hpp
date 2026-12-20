#pragma once

#if defined(WITH_POSTGRESQL) && defined(WITH_SSL)

#include "apostol/http.hpp"
#include "apostol/apostol_module.hpp"
#include "apostol/jwt.hpp"
#include "apostol/oauth_providers.hpp"
#include "apostol/pg.hpp"
#include "apostol/service_token.hpp"
#include "apostol/site_config.hpp"

#include "DeferredResponse.hpp"
#include "LogGate.hpp"

#include "apostol/fetch_client.hpp"

#include <nlohmann/json_fwd.hpp>

#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace apostol
{

class Application;

// ─── AuthServer ──────────────────────────────────────────────────────────────
//
// OAuth 2.0 Authorization Server — ports v1 CAuthServer.
//
// Handles all requests under /oauth2/:
//   GET  /oauth2/authorize  — issue code to a signed-in user, else login/consent page
//   GET  /oauth2/code[/provider] — exchange auth code from external provider
//   GET  /oauth2/callback   — redirect to callback URL
//   GET  /oauth2/identifier — GET form of identifier lookup
//   POST /oauth2/token      — token endpoint (all grant types)
//   POST /oauth2/challenge  — authorization challenge: a first-party client signs
//                             a user in by a one-time code sent by SMS and gets
//                             an authorization code for /oauth2/token
//   POST /oauth2/identifier — identifier lookup
//   POST /oauth2/consent    — "Allow" on the consent screen: record it, issue a code
//   POST /oauth2/deny       — "Deny" on the consent screen: access_denied to the client
//   POST /oauth2/revoke     — RFC 7009 token revocation (access, refresh or id
//                             token, its session closed with it), or the
//                             browser's sign-out — see do_revoke below
//
// Guard: WITH_POSTGRESQL && WITH_SSL.
// External providers (Google OAuth): additionally WITH_CURL.
//
class AuthServer final : public ApostolModule
{
public:
    explicit AuthServer(Application& app);

    std::string_view name() const override { return "AuthServer"; }
    bool enabled() const override { return enabled_; }
    bool check_location(const HttpRequest& req) const override;
    void heartbeat(std::chrono::system_clock::time_point now) override;

    /// Closes the service session. Every client_credentials grant creates a row in
    /// db.session and nothing collects them, so leaving without this leaks one per
    /// worker per restart.
    void on_stop() override;

protected:
    void init_methods() override;

private:
    // ── GET routes ───────────────────────────────────────────────────────────
    void do_get(const HttpRequest& req, HttpResponse& resp);

    // ── POST routes ──────────────────────────────────────────────────────────
    void do_post(const HttpRequest& req, HttpResponse& resp);

    // ── Endpoints ────────────────────────────────────────────────────────────
    void do_token(const HttpRequest& req, HttpResponse& resp);

    /// POST /oauth2/challenge — the authorization challenge endpoint of OAuth 2.0
    /// for first-party applications. Body only, no client secret; the database
    /// (daemon.authorization_challenge) decides every answer, this relays it.
    void do_challenge(const HttpRequest& req, HttpResponse& resp);
    void do_identifier(const HttpRequest& req, HttpResponse& resp);

    /// GET /oauth2/providers — the external sign-in providers the login screen offers.
    /// Unauthenticated (the screen calls it before anyone signs in), so it returns a
    /// strict field-by-field projection, never a serialised OAuthApp: that struct
    /// carries client_secret. Only providers with `external` set are listed —
    /// `default` and `bridge` are our own applications, not sign-in options.
    void do_providers(const HttpRequest& req, HttpResponse& resp);

    /// POST /oauth2/consent — the answer to the consent screen. Records the user's
    /// consent for this client, then issues the code and redirects, exactly as the
    /// authorize endpoint would have done had the consent already stood.
    ///
    /// POST, not GET, and guarded by a double-submit token: a signed-in browser
    /// carries its cookies wherever a third-party page sends it, and __Secure-AT is
    /// SameSite=None, so it rides along on a cross-site POST too. The Origin header
    /// cannot be the guard here — the ecosystem's own nginx recipe overwrites it on
    /// every /oauth2/ request, so it always reads as ours. See from_consent_screen.
    void do_consent(const HttpRequest& req, HttpResponse& resp);

    /// POST /oauth2/deny — the other answer to the consent screen. Checks the
    /// request as do_consent does and returns access_denied to the client's
    /// registered redirect_uri. Needs no session and asks the database nothing.
    void do_deny(const HttpRequest& req, HttpResponse& resp);

    /// What the consent screen posts with either answer.
    struct ConsentAnswer
    {
        std::string client_id;
        std::string redirect_uri;
        std::string scope;
        std::string state;
        std::string access_type;
        std::string response_type;
        std::string consent_token;
        std::string max_age;
        std::string code_challenge;
        std::string code_challenge_method;
    };

    /// Read the answer from the request body and validate its client, redirect_uri
    /// and scope. Returns nullopt after filling @p resp with the error page; only
    /// with a value may an error be sent to redirect_uri.
    std::optional<ConsentAnswer> read_consent_answer(const HttpRequest& req,
                                                     HttpResponse& resp,
                                                     const std::string& redirect_err) const;

    /// True when the answer was submitted by our own consent screen. Otherwise
    /// fills @p resp with the error page and logs the refusal under @p action.
    bool from_consent_screen(const HttpRequest& req, HttpResponse& resp,
                             const std::string& redirect_err,
                             const ConsentAnswer& answer,
                             std::string_view action) const;

    /// POST /oauth2/revoke — close the session a token belongs to.
    ///
    /// Two forms. With a body it is RFC 7009: `token` in the body, an access or a
    /// refresh token, and no cookie is touched — the form for a server-side client.
    /// daemon.session_revoke (db-platform 1.2.32 or later) looks the token up
    /// among live access, refresh and id tokens, so `token_type_hint` is accepted
    /// and searched past (§2.1); a token found closes its session and every token
    /// issued with it, a token not found — an authorization code, an expired
    /// access token among them — is answered 200 all the same (§2.2), and a
    /// failure 503 (§2.2.1). To end a session whose access token has expired,
    /// send its refresh token.
    /// Without a body it is the browser's sign-out: the front end is cookie-only
    /// and holds no token it could send, so the pair is read from
    /// __Secure-AT/__Secure-RT and every credential cookie is erased on the
    /// answer. See do_revoke for what guards the second form, and why an expired
    /// access token is renewed before closing.
    void do_revoke(const HttpRequest& req, HttpResponse& resp);

    /// Arm the deadline of a revocation's answer on @p conn: past kRevokeWindow
    /// with no answer the client is told 503 (§2.2.1) — and with @p browser the
    /// credential cookies are erased on it, as on every answer of that form. Every
    /// branch below answers through the returned object, so the first answer,
    /// the database's or the deadline's, is the only one.
    std::shared_ptr<DeferredResponse> arm_revoke(std::shared_ptr<HttpConnection> conn,
                                                 bool browser, const std::string& peer);

    /// The body form: daemon.session_revoke(@p token, @p hint) and answer through
    /// @p deferred — 200 whether the token was revoked or not found, 503 on any
    /// failure.
    void revoke_token(std::shared_ptr<DeferredResponse> deferred,
                      const std::string& token, const std::string& hint,
                      const std::string& peer);

    /// Close the session @p access_token names and answer through @p deferred.
    /// With @p browser the answer also erases the credential cookies.
    void revoke_session(std::shared_ptr<DeferredResponse> deferred,
                        const std::string& access_token,
                        bool browser, const std::string& peer);

    /// Pass the pair through daemon.refresh_token first, then close by the access
    /// token it answers with. An expired access token is refused by
    /// daemon.session_close while its session and refresh token live on; the
    /// database, not this process's clock, decides which of the two it is —
    /// RefreshToken hands a still-valid token back unchanged.
    void revoke_with_refresh(std::shared_ptr<DeferredResponse> deferred,
                             const std::string& access_token,
                             const std::string& refresh_token,
                             const std::string& peer);

    /// Look up the client and validate redirect_uri and scope against its
    /// registration. Returns nullptr after filling @p resp with the RFC 6749 error.
    ///
    /// The lookup is restricted to clients of the local provider: an entry under an
    /// external provider registers that provider's tokens for verification and is
    /// not a client of ours, so it must not reach the endpoints that act on behalf
    /// of a signed-in user.
    const OAuthApp* validate_client(HttpResponse& resp,
                                    const std::string& redirect_err,
                                    const std::string& client_id,
                                    const std::string& redirect_uri,
                                    const std::string& scope) const;

    /// Issue an authorization code for an already signed-in user and redirect the
    /// browser to @p redirect_uri with ?code=&state=. Deferred (async DB call).
    /// @p redirect_login is a complete login-page URL, used when the session
    /// turns out to be stale; @p redirect_consent a complete consent-page URL, used
    /// when the user has not yet granted this client access. When @p consent is
    /// true the user has just answered that screen and the consent is recorded.
    /// A non-empty @p code_challenge (S256, already checked) is stored with the
    /// code, and the code is then exchanged only with its code_verifier.
    void issue_authorization_code(const HttpRequest& req, HttpResponse& resp,
                                  const std::string& session,
                                  const std::string& client_id,
                                  const std::string& redirect_uri,
                                  const std::string& scope,
                                  const std::string& state,
                                  const std::string& access_type,
                                  const std::string& redirect_login,
                                  const std::string& redirect_consent,
                                  const std::string& redirect_error,
                                  bool consent,
                                  const std::string& max_age = {},
                                  bool silent = false,
                                  const std::string& code_challenge = {});

    /// Ask db-platform for a service token when ServiceToken says one is due, and
    /// report the outcome back to it. Called from heartbeat().
    void refresh_service_token();

    /// Session code of the signed-in user, or empty if there is none.
    /// Reads the __Host-SID cookie; falls back to the "sub" claim of __Secure-AT.
    std::string session_from_request(const HttpRequest& req) const;

    // ── OAuth2 error responses (RFC 6749 format) ─────────────────────────────
    static void reply_oauth2_error(HttpResponse& resp, HttpStatus status,
                                   std::string_view error,
                                   std::string_view description);

    /// 401 invalid_client from the token endpoint (RFC 6749 §5.2). When the
    /// client authenticated through the Authorization header, the challenge
    /// names the scheme it used (Basic); reply_oauth2_error's Bearer challenge
    /// belongs to protected resources, not to client authentication.
    static void reply_invalid_client(HttpResponse& resp, bool by_header,
                                     std::string_view description);

    static void redirect_error(HttpResponse& resp, std::string_view location,
                               int code, std::string_view error,
                               std::string_view message);

    /// Deliver an OAuth2 error to the *client*, on its own redirect_uri, as
    /// RFC 6749 §4.1.2.1 requires. Use once the client is known and its
    /// redirect_uri validated; redirect_error sends the user to the site's error
    /// page instead, which is right only while the client is not yet established.
    static void redirect_client_error(HttpResponse& resp,
                                      const std::string& redirect_uri,
                                      std::string_view error,
                                      std::string_view description,
                                      const std::string& state);

    static void set_secure_cookies(HttpResponse& resp,
                                   std::string_view access_token,
                                   std::string_view refresh_token,
                                   std::string_view session,
                                   std::string_view domain);

    static void set_service_cookies(HttpResponse& resp,
                                    std::string_view access_token,
                                    std::string_view refresh_token);

    /// The mirror of the two above: erase every credential cookie this module
    /// issues, with the attributes it issued them with.
    static void clear_secure_cookies(HttpResponse& resp);

    /// Erase the cookie in which the sign-in page keeps the application request
    /// of an external sign-in.
    static void clear_request_cookie(HttpResponse& resp);

    // ── JWT ──────────────────────────────────────────────────────────────────
    std::string get_public_key(std::string_view kid,
                               std::string_view provider) const;

    // ── External providers ──────────────────────────────────────────────────
    // Keep the cookie with the verified provider state until the database
    // answers. Check the client and its registered URI at redirect time.
    struct ProviderReturn {
        std::string request_cookie;
        std::string login_state;
    };

    void login(std::shared_ptr<DeferredResponse> deferred,
               const ProviderReturn& route,
               const std::string& redirect,
               const std::string& redirect_error,
               const std::string& agent,
               const std::string& host,
               const std::string& origin,
               const nlohmann::json& token_json);

    void fetch_access_token(std::shared_ptr<HttpConnection> conn,
                            const OAuthApp& app,
                            std::string_view code,
                            const std::string& origin,
                            const std::string& redirect,
                            const std::string& redirect_error,
                            const std::string& agent,
                            const std::string& host,
                            const ProviderReturn& route);

    void fetch_userinfo(std::shared_ptr<DeferredResponse> deferred,
                        const ProviderReturn& route,
                        const std::string& provider_name,
                        const std::string& access_token,
                        const std::string& redir,
                        const std::string& redir_error,
                        const std::string& agent,
                        const std::string& host,
                        const std::string& origin);

    void fetch_certs(const std::string& provider_name, const std::string& cert_uri);
    void fetch_providers();
    void check_providers();

    // ── Helpers ──────────────────────────────────────────────────────────────

    /// Extract action from "/oauth2/<action>[/extra]".
    static std::string extract_action(std::string_view path);

    /// Extract third segment: "/oauth2/code/<provider>" → "provider".
    static std::string extract_provider(std::string_view path);

    /// Parse comma/space separated string, split into valid/invalid against allowed list.
    static void parse_string_list(std::string_view input,
                                  const std::vector<std::string>& allowed,
                                  std::vector<std::string>& valid,
                                  std::vector<std::string>& invalid);

    // ── State ────────────────────────────────────────────────────────────────
    PgPool& pool_;
    FetchClient fetch_;
    EventLoop& loop_;   // worker event loop — arms the deferred-response safety timer

    /// The module's own access token, for work a caller cannot authenticate for
    /// yet — see do_identifier. Obtained server-side with the client credentials
    /// grant, which RFC 6749 §4.4 permits only to confidential clients: this
    /// module is one, the page it serves is not.
    ///
    /// ServiceToken itself holds only the lifecycle — when the token is good, when
    /// to renew, how long to back off. Obtaining one is db-platform's business
    /// (daemon.token, api.signout) and therefore lives here, in a module that
    /// depends on db-platform, not in the framework, which does not.
    ServiceToken service_token_;

    Logger& log_;
    const OAuthProviders& providers_;
    const SiteConfigs& sites_;
    bool enabled_;

    /// module.AuthServer.client_credentials_by_origin (default true). When
    /// false, a client_credentials grant whose secret this module would fill
    /// in from the Origin check is refused (400 unauthorized_client): the
    /// grant is for confidential clients (RFC 6749 §4.4), and a secret handed
    /// out to anyone who sends the right Origin makes the client public.
    bool client_credentials_by_origin_ = true;

    /// The client_ids allowed to use the JWT bearer grant (RFC 7523) on
    /// /oauth2/token: module.AuthServer.jwt_bearer_clients as configured
    /// (after ${VAR} expansion), kept only when module.AuthServer.jwt_bearer
    /// is on. Empty — the grant is off: refused with 400
    /// unsupported_grant_type before the database is asked. Otherwise the
    /// client must authenticate with its own client_id and client_secret
    /// (see jwt_bearer_client), or the answer is 401 invalid_client; an
    /// authenticated client that is not in the list gets
    /// 400 unauthorized_client.
    /// Read when the module is created: a change takes effect when the
    /// worker is restarted (a SIGHUP of a master/worker setup does that).
    std::vector<std::string> jwt_bearer_clients_;

    /// Reads jwt_bearer and jwt_bearer_clients and says at start what will
    /// not work: an entry no local client answers to, a key on with no client.
    void load_jwt_bearer(Application& app);

    /// Refusals of the JWT bearer grant while it is off, logged at most once a
    /// minute per worker process with the number held back: they show whether
    /// a client still sends the grant, and a client can cause them at any rate.
    LogGate jwt_bearer_off_log_{std::chrono::minutes(1)};

    /// Refusals of an authenticated client that is not in
    /// jwt_bearer_clients, on the same terms.
    LogGate jwt_bearer_unlisted_log_{std::chrono::minutes(1)};

    // JWKS key cache (runtime, per-provider)
    struct ProviderKeyCache {
        enum class Status { unknown, fetching, success, failed };
        Status status = Status::unknown;
        std::chrono::system_clock::time_point status_time;
        std::unordered_map<std::string, std::string> keys; // kid → PEM
    };
    std::unordered_map<std::string, ProviderKeyCache> key_cache_;
    std::chrono::system_clock::time_point next_heartbeat_;
};

} // namespace apostol

#endif // WITH_POSTGRESQL && WITH_SSL
