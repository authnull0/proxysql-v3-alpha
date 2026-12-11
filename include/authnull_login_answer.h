#ifndef AUTHNULL_LOGIN_ANSWER_H
#define AUTHNULL_LOGIN_ANSWER_H

// A database login's question to authn-service (do-authenticationV4), and how its answer is judged.
//
// The MySQL login (MySQL_Session) builds its request and judges the answer here; the call itself
// runs off the worker thread (authnull_mfa_call.h). The rules are the PostgreSQL path's
// (PgSQL_Protocol.cpp): anything but an explicit, complete approval denies -- a timeout, an HTTP
// error, an unreadable body, isValid that is not boolean true, or an approval missing the database,
// the privileges or the field-masking map. A refusal's message is kept for the client
// (authnull_refusal.h). An approval brings the policy's session controls (authnull_session_limits.h)
// and whether to record the session (authnull_recording.h), and its statement blocklist and row cap
// (authnull_blocklist.h).
// test/authnull/authnull_login_answer_test.cpp.

#include <map>
#include <string>
#include <vector>

#include "../deps/json/json.hpp"
#include "authnull_auth.h"
#include "authnull_blocklist.h"

// authnullAddServiceSecret: a service-account login ("<db role>,svc:<account>") proves itself with
// the account's secret, which the client sends as its cleartext password; it goes to authn-service
// as serviceSecret. Like the token, it is a credential: the request body is never logged.
// A desktop tool's login ("<db role>,dsk:<handle>") sends the person's desktop session key the same
// way; it goes as desktopKey (authnull_auth.h, authnullIsDesktopToken).
inline void authnullAddServiceSecret(nlohmann::json& req, const std::string& token, const char* password) {
	if (password == nullptr || *password == '\0') return;
	if (authnullIsServiceToken(token)) req["serviceSecret"] = password;
	else if (authnullIsDesktopToken(token)) req["desktopKey"] = password;
}

// authnullLoginRequest is the request body. token is the connection token the client sent
// ("user,token"); it is a bearer credential and is never logged.
inline std::string authnullLoginRequest(const std::string& engine, int org_id, int tenant_id, const std::string& user,
		const std::string& client_ip, const std::string& proxy_ip, const std::string& database, const std::string& token,
		unsigned long long proxy_session_id, long long now_s, const std::string& service_secret = "") {
	nlohmann::json req = {
		{"username", user},
		{"credentialType", "DATABASE"},
		{"orgId", org_id},
		{"tenantId", tenant_id},
		{"requestId", ""},
		{"dbUser", user},
		{"userIp", client_ip},
		{"database_host", proxy_ip},
		{"hostname", database},
		{"databaseType", engine},
		{"databaseName", database},
		{"token", token},
		// The access log keeps it, so the session ProxySQL's process list shows can be named
		// (authnull-service docs/DB-LIVE-SESSIONS.md).
		{"proxySessionId", proxy_session_id},
		{"timestamp", now_s},
	};
	authnullAddServiceSecret(req, token, service_secret.c_str());
	return req.dump();
}


struct AuthnullLoginAnswer {
	bool approved = false;
	std::string why;     // for the log, when not approved
	std::string refusal; // authn-service's message for the client, when it refused
	std::string database;
	std::vector<std::string> privileges;
	std::vector<std::string> tables;
	std::map<std::string, std::vector<std::string>> masking; // table -> masked columns
	bool has_limits = false;
	int max_minutes = 0, idle_minutes = 0;
	long long ends_s = 0;
	bool record = false;
	AuthnullStatementPolicy policy; // blockedCommands, blockedPatterns, maxRows (authnull_blocklist.h)
};

// authnullStatementPolicyFromJSON reads blockedCommands, blockedPatterns and maxRows from a
// credentialSubject (authnull_blocklist.h). Missing, empty or not of their type: none, no cap; an
// entry that is not a string is skipped.
inline AuthnullStatementPolicy authnullStatementPolicyFromJSON(const nlohmann::json& c) {
	AuthnullStatementPolicy p;
	if (!c.is_object()) return p;
	auto list = [&c](const char* k, std::string (*keep)(const std::string&)) {
		std::vector<std::string> out;
		if (!c.contains(k) || !c[k].is_array()) return out;
		for (const auto& v : c[k]) {
			if (!v.is_string()) continue;
			std::string s = keep(v.get<std::string>());
			if (!s.empty()) out.push_back(s);
		}
		return out;
	};
	p.blocked_commands = list("blockedCommands", authnullPolicyCommand);
	p.blocked_patterns = list("blockedPatterns", authnullPolicyPattern);
	if (c.contains("maxRows") && c["maxRows"].is_number()) {
		const double v = c["maxRows"].get<double>();
		if (v >= 1) p.max_rows = v >= 1e15 ? 1000000000000000ULL : static_cast<unsigned long long>(v);
	}
	return p;
}

// authnullJudgeLoginAnswer reads the call's outcome: curl_code (CURLcode; -1 when it never ran),
// the HTTP status and the body.
inline AuthnullLoginAnswer authnullJudgeLoginAnswer(int curl_code, long http_code, const std::string& body) {
	AuthnullLoginAnswer a;
	if (curl_code != 0) {
		a.why = curl_code < 0 ? "the MFA call could not be made" : "the MFA call failed (curl " + std::to_string(curl_code) + ")";
		return a;
	}
	if (http_code < 200 || http_code >= 300) {
		a.why = "authn-service answered HTTP " + std::to_string(http_code);
		return a;
	}
	nlohmann::json r;
	try {
		r = nlohmann::json::parse(body);
	} catch (const nlohmann::json::exception&) {
		a.why = "authn-service's answer is not JSON";
		return a;
	}
	if (!r.is_object() || !r.contains("isValid") || !r["isValid"].is_boolean() || !r["isValid"].get<bool>()) {
		a.why = "refused by authn-service";
		if (r.is_object() && r.contains("message") && r["message"].is_string()) {
			a.refusal = r["message"].get<std::string>();
		}
		return a;
	}
	const nlohmann::json* cs = nullptr;
	if (r.contains("credential") && r["credential"].is_object() && r["credential"].contains("credentialSubject") &&
		r["credential"]["credentialSubject"].is_object()) {
		cs = &r["credential"]["credentialSubject"];
	} else if (r.contains("credentialSubject") && r["credentialSubject"].is_object()) {
		cs = &r["credentialSubject"];
	}
	// An approval alone opens nothing: without the privileges and the masking map the session would
	// run unrestricted and unmasked.
	if (cs == nullptr) {
		a.why = "approved, but the answer carries no credentialSubject";
		return a;
	}
	const nlohmann::json& c = *cs;
	if (!c.contains("databaseName") || !c["databaseName"].is_string()) {
		a.why = "approved, but credentialSubject has no databaseName";
		return a;
	}
	try {
		if (c.contains("privilege") && c["privilege"].is_array()) {
			a.privileges = c["privilege"].get<std::vector<std::string>>();
		}
		if (c.contains("tables") && c["tables"].is_array()) {
			a.tables = c["tables"].get<std::vector<std::string>>();
		}
	} catch (const nlohmann::json::exception&) {
		a.privileges.clear();
	}
	if (a.privileges.empty()) {
		a.why = "approved, but no privileges were returned";
		return a;
	}
	if (!c.contains("fieldMasking") || !c["fieldMasking"].is_object()) {
		a.why = "approved, but credentialSubject has no fieldMasking object";
		return a;
	}
	const nlohmann::json& fm = c["fieldMasking"];
	for (const auto& t : a.tables) {
		if (fm.contains(t) && fm[t].is_array()) {
			try {
				a.masking[t] = fm[t].get<std::vector<std::string>>();
			} catch (const nlohmann::json::exception&) {
				a.masking[t] = {};
			}
		} else {
			a.masking[t] = {};
		}
	}
	a.database = c["databaseName"].get<std::string>();
	if (c.contains("session") && c["session"].is_object()) {
		const nlohmann::json& s = c["session"];
		auto minutes = [&s](const char* k) -> int {
			if (!s.contains(k) || !s[k].is_number_integer()) return 0;
			long long v = s[k].get<long long>();
			if (v <= 0) return 0;
			return v > 525600 ? 525600 : static_cast<int>(v);
		};
		a.max_minutes = minutes("maxDurationMinutes");
		a.idle_minutes = minutes("idleTimeoutMinutes");
		if (s.contains("endsAt") && s["endsAt"].is_number_integer() && s["endsAt"].get<long long>() > 0) {
			a.ends_s = s["endsAt"].get<long long>();
		}
		a.has_limits = a.max_minutes > 0 || a.idle_minutes > 0 || a.ends_s > 0;
		a.record = s.contains("record") && s["record"].is_boolean() && s["record"].get<bool>();
	}
	a.policy = authnullStatementPolicyFromJSON(c);
	a.approved = true;
	return a;
}

#endif // AUTHNULL_LOGIN_ANSWER_H
