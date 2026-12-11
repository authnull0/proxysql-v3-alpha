// Standalone test for include/authnull_auth.h. No ProxySQL build needed:
//
//   g++ -std=c++17 -Wall -Wextra -Iinclude test/authnull/authnull_auth_test.cpp -o /tmp/authnull_auth_test && /tmp/authnull_auth_test
//
// Exits non-zero on the first failure.
#include "authnull_auth.h"

#include <cstdio>
#include <string>

// The session types as proxysql_structs.h orders them. The header takes the type as a template
// parameter, so this test does not need ProxySQL's headers.
enum session_type { MYSQL, ADMIN, STATS, SQLITE, CLICKHOUSE, PGSQL };

static int failures = 0;

static void expect(bool got, bool want, const char* what) {
	if (got != want) {
		std::fprintf(stderr, "FAIL %s: got %d, want %d\n", what, got, want);
		failures++;
	}
}

int main() {
	// The bypass this replaces: on the Postgres client port, a database role named "admin" kept the
	// password the client sent and never called AuthNull.
	expect(authnullRequiresMFA(PGSQL, PGSQL, "admin"), true, "client port, role named admin");
	expect(authnullRequiresMFA(PGSQL, PGSQL, "ADMIN"), true, "client port, role named ADMIN");
	expect(authnullRequiresMFA(PGSQL, PGSQL, "dbmfa_reader"), true, "client port, ordinary role");
	expect(authnullRequiresMFA(PGSQL, PGSQL, ""), true, "client port, empty name");

	// ProxySQL's own interfaces (6132 admin, stats) authenticate against ProxySQL's credentials and
	// have no AuthNull token: they keep the normal password check, whatever the username.
	expect(authnullRequiresMFA(ADMIN, PGSQL, "admin"), false, "admin interface, admin");
	expect(authnullRequiresMFA(ADMIN, PGSQL, "radmin"), false, "admin interface, radmin");
	expect(authnullRequiresMFA(STATS, PGSQL, "stats"), false, "stats interface");
	expect(authnullRequiresMFA(SQLITE, PGSQL, "admin"), false, "sqlite interface");

	// The MySQL client port gates the same way (MySQL_Session.cpp: session_type == MYSQL).
	expect(authnullRequiresMFA(MYSQL, MYSQL, "admin"), true, "mysql client port, admin");
	expect(authnullRequiresMFA(ADMIN, MYSQL, "admin"), false, "mysql admin interface");

	// A MySQL client login is "user,token" with the token as its password too (the console's
	// connection string). ProxySQL cannot read a password through MySQL's salted hash, so the
	// password check stands aside for exactly these logins: a client session, with a token, for a
	// user ProxySQL knows -- and the MFA call that follows decides. Not mid-way through an auth
	// switch, where the final round decides.
	expect(authnullTokenLoginAccepted(false, false, true, true, true), true, "client session, token, known user");
	expect(authnullTokenLoginAccepted(true, false, true, true, true), true, "the password matched anyway");
	expect(authnullTokenLoginAccepted(false, false, false, true, true), false, "admin/stats session");
	expect(authnullTokenLoginAccepted(false, false, true, false, true), false, "no token");
	expect(authnullTokenLoginAccepted(false, false, true, true, false), false, "a user ProxySQL does not know");
	expect(authnullTokenLoginAccepted(false, true, true, true, true), false, "an auth switch in progress");
	expect(authnullTokenLoginAccepted(true, true, true, true, true), true, "a verified password stays verified");

	// A MySQL service-account login ("<role>,svc:<account>") proves itself with the account's secret.
	// MySQL's usual methods send a salted hash of the password, so the secret could never reach
	// authn-service: the client is switched to mysql_clear_password, once, at the start.
	expect(authnullServiceNeedsClearPassword(true, "svc:etl", false, 0), true, "service login, hashed method: switch");
	expect(authnullServiceNeedsClearPassword(true, "svc:etl", true, 0), false, "already clear-password");
	expect(authnullServiceNeedsClearPassword(true, "svc:etl", false, 2), false, "an auth switch already under way");
	expect(authnullServiceNeedsClearPassword(true, "1b4e28ba-2fa1-11d2-883f-0016d3cca427", false, 0), false, "a person's token");
	expect(authnullServiceNeedsClearPassword(true, "svc:", false, 0), false, "svc: with no account");
	expect(authnullServiceNeedsClearPassword(true, "SVC:etl", false, 0), false, "prefix is lower case, as authn-service reads it");
	expect(authnullServiceNeedsClearPassword(false, "svc:etl", false, 0), false, "admin/stats session");

	// What is forwarded as the secret: only a clear-text password, only for a service login. A salted
	// hash is not the secret and must never be sent as one.
	{
		const unsigned char pw[] = "dsa_s3cret";
		expect(authnullServiceSecretFromClient("svc:etl", true, pw, 10) == "dsa_s3cret", true, "clear-password secret kept");
		expect(authnullServiceSecretFromClient("svc:etl", false, pw, 10).empty(), true, "hashed reply never forwarded");
		expect(authnullServiceSecretFromClient("tok-1", true, pw, 10).empty(), true, "a person's login carries no secret");
		expect(authnullServiceSecretFromClient("svc:etl", true, nullptr, 0).empty(), true, "no password");
		expect(authnullServiceSecretFromClient("svc:etl", true, pw, 0).empty(), true, "empty password");
	}

	// A service account's secret or access token crosses the network as its password, so a service
	// login must be on TLS (service_require_tls, on by default). People's logins carry a one-time
	// token in the username and are not affected; the setting can be turned off.
	expect(authnullServiceNeedsTLS("svc:etl", false, true), true, "service login, no TLS: refused");
	expect(authnullServiceNeedsTLS("svc:etl", true, true), false, "service login over TLS");
	expect(authnullServiceNeedsTLS("svc:etl", false, false), false, "requirement turned off");
	expect(authnullServiceNeedsTLS("1b4e28ba-2fa1-11d2-883f-0016d3cca427", false, true), false, "a person's login");
	expect(authnullServiceNeedsTLS("svc:", false, true), false, "svc: naming no account is not a service login");
	expect(std::string(AUTHNULL_SERVICE_TLS_REFUSAL).find("TLS") != std::string::npos, true, "the refusal says TLS");

	// A desktop tool (pgAdmin, DBeaver) logs in as "<role>,dsk:<handle>" with the person's desktop
	// session key as its password, the same for the whole session so the tool can keep it saved
	// (authn-service utils/desktop_session.go). The key is a credential like a service secret: asked
	// for in clear text on MySQL, forwarded, and only over TLS.
	expect(authnullIsDesktopToken("dsk:k3f9x2ab7q"), true, "desktop token");
	expect(authnullIsDesktopToken("dsk:"), false, "dsk: with no handle");
	expect(authnullIsDesktopToken("svc:etl"), false, "a service token is not a desktop token");
	expect(authnullIsDesktopToken("1b4e28ba-2fa1-11d2-883f-0016d3cca427&&pgAdmin"), false, "an old pgAdmin token");
	expect(authnullServiceNeedsClearPassword(true, "dsk:k3f9x2ab7q", false, 0), true, "desktop login, hashed method: switch");
	expect(authnullServiceNeedsClearPassword(true, "dsk:k3f9x2ab7q", true, 0), false, "desktop login already clear-password");
	{
		const unsigned char key[] = "dk_s3cret";
		expect(authnullServiceSecretFromClient("dsk:k3f9x2ab7q", true, key, 9) == "dk_s3cret", true, "desktop key kept");
		expect(authnullServiceSecretFromClient("dsk:k3f9x2ab7q", false, key, 9).empty(), true, "desktop: hashed reply never forwarded");
	}
	expect(authnullServiceNeedsTLS("dsk:k3f9x2ab7q", false, true), true, "desktop login, no TLS: refused");
	expect(authnullServiceNeedsTLS("dsk:k3f9x2ab7q", true, true), false, "desktop login over TLS");
	expect(std::string(AUTHNULL_SERVICE_TLS_REFUSAL).find("desktop") != std::string::npos, true, "the refusal names desktop sessions");

	if (failures) {
		std::fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	std::puts("ok");
	return 0;
}
