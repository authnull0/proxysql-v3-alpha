// Which ProxySQL logins go through AuthNull MFA.
//
// Every login on a CLIENT port does -- the port databases are reached through (6133 Postgres,
// 6033 MySQL) -- whatever the username. ProxySQL's own interfaces (admin, stats, sqlite) do not:
// they authenticate against ProxySQL's credentials and carry no AuthNull token.
//
// The Postgres path used to decide this by USERNAME: a login named "admin" kept the password the
// client sent and never called AuthNull, on any port. The intent was the admin interface (6132),
// which shares this login code; the effect was that a database role called "admin", once in
// pgsql_users, reached the database on 6133 with its password alone. The MySQL path already decided
// by session type (MySQL_Session.cpp), which is what this does for both.
//
// session_type and client_session_type are ProxySQL's proxysql_session_type; it is a template
// parameter so the test needs no ProxySQL headers. username is deliberately not consulted.
#ifndef AUTHNULL_AUTH_H
#define AUTHNULL_AUTH_H

#include <string>

template <typename SessionType>
inline bool authnullRequiresMFA(SessionType session_type, SessionType client_session_type,
	const std::string& /* username: never an exemption */) {
	return session_type == client_session_type;
}

// authnullTokenLoginAccepted: whether a MySQL login passes ProxySQL's password check.
//
// The console's MySQL connection string is "-u<user>,<token> -p<token>": the token is the
// credential, and authn-service decides on it in the MFA call that follows. ProxySQL compares the
// client's password with the account's in mysql_users through MySQL's salted hash, so it can
// neither read the token there nor swap in the backend password the way the PostgreSQL path does
// (PgSQL_Protocol.cpp, pass2). The check therefore stands aside for exactly these logins: a client
// session, carrying a token, for a user ProxySQL has an account for -- and not part-way through an
// auth switch, where the final round decides. Everything else keeps the password check.
inline bool authnullTokenLoginAccepted(bool password_ok, bool auth_in_progress, bool client_session,
		bool has_token, bool account_exists) {
	if (password_ok) return true;
	return !auth_in_progress && client_session && has_token && account_exists;
}

// A MySQL service-account login ("<db role>,svc:<account>") proves itself with the account's secret,
// which authn-service checks (authnull_login_answer.h, serviceSecret). MySQL's usual methods
// (mysql_native_password, caching_sha2_password) send a salted hash of the password, never the
// password, so the secret could not reach authn-service. Such a login is switched to
// mysql_clear_password, once, before any other auth switch, as the LDAP path does for users
// ProxySQL does not know. The client must allow the clear-text method (mysql
// --enable-cleartext-plugin, the clear-password plugin in a driver) and should be on TLS: the
// secret then crosses the network as typed, as a PostgreSQL client's password does.
inline bool authnullIsServiceToken(const std::string& token) {
	return token.size() > 4 && token.compare(0, 4, "svc:") == 0;
}

// A desktop tool's login (pgAdmin, DBeaver: "<db role>,dsk:<handle>") carries the person's desktop
// session key as its password, the same for the whole session so the tool can keep it saved
// (authn-service utils/desktop_session.go). The key is a credential like a service secret: switched
// to clear text on MySQL, forwarded as desktopKey, and only over TLS.
inline bool authnullIsDesktopToken(const std::string& token) {
	return token.size() > 4 && token.compare(0, 4, "dsk:") == 0;
}

// authnullTokenTakesPassword: the login's password is a credential authn-service checks.
inline bool authnullTokenTakesPassword(const std::string& token) {
	return authnullIsServiceToken(token) || authnullIsDesktopToken(token);
}

// authnullServiceNeedsClearPassword: switch this login to mysql_clear_password now.
inline bool authnullServiceNeedsClearPassword(bool client_session, const std::string& token,
		bool already_clear_password, int switching_auth_stage) {
	return client_session && authnullTokenTakesPassword(token) && !already_clear_password && switching_auth_stage == 0;
}

// authnullServiceSecretFromClient: the secret to forward, from the client's password -- only a
// clear-text one, only for a service or desktop login; empty otherwise. A salted hash is never a secret.
inline std::string authnullServiceSecretFromClient(const std::string& token, bool clear_password,
		const unsigned char* pass, size_t pass_len) {
	if (!authnullTokenTakesPassword(token) || !clear_password || pass == nullptr || pass_len == 0) return "";
	return std::string(reinterpret_cast<const char*>(pass), pass_len);
}

// A service login's secret or access token, and a desktop session's key, cross the network as the
// password, so such a login must be on
// TLS (service_require_tls in [authnull], AUTHNULL_SERVICE_REQUIRE_TLS; on by default). Refused
// without TLS before anything is sent to authn-service; on MySQL the clear-text password is then
// never asked for. People's logins carry a one-time token in the username and are not affected.
// psql, JDBC and the MySQL client already prefer TLS when the proxy offers it (have_ssl).
#define AUTHNULL_SERVICE_TLS_REFUSAL \
	"service accounts and desktop sessions must connect over TLS (PostgreSQL: sslmode=require; MySQL: --ssl-mode=REQUIRED)"

inline bool authnullServiceNeedsTLS(const std::string& token, bool encrypted, bool require_tls) {
	return require_tls && authnullTokenTakesPassword(token) && !encrypted;
}

#endif // AUTHNULL_AUTH_H
