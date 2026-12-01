
#include <openssl/rand.h>
#include "proxysql.h"
#include "cpp.h"
#include "authnull_net.h"
#include "authnull_auth.h"
#include "authnull_backend_role.h"
#include "authnull_tls.h"
#include "authnull_session_limits.h"
#include "authnull_recording.h"
#include "authnull_login_answer.h"
#include "authnull_mfa_call.h"
#include "authnull_admin_error.h"
#include "PgSQL_Authentication.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Protocol.h"
#include <syslog.h>
#include "authnull_caller_token_curl.h"
#include "authnull_curl_cancel.h"
extern "C" {
#include "usual/time.h"
}
//#include "usual/time.c"

extern PgSQL_Authentication* GloPgAuth;

/*
 * PgSQL type OIDs for result sets
 */
#define BYTEAOID 17
#define INT8OID 20
#define INT4OID 23
#define TEXTOID 25
#define NUMERICOID 1700


void PG_pkt::make_space(unsigned int len) {
	if (ownership == false)  return;

	if ((size + len) <= capacity) {
		return;
	} else {
		capacity = l_near_pow_2(size + len);
		ptr = (char *)realloc(ptr, capacity);
	}
}

void PG_pkt::put_char(char val) {
	make_space(sizeof(char));
	ptr[size++] = val;
}

void PG_pkt::put_uint16(uint16_t val) {
	make_space(4);
	ptr[size++] = (val >> 8) & 255;
	ptr[size++] = val & 255;
}

void PG_pkt::put_uint32(uint32_t val) {
	make_space(4);
	ptr[size++] = (val >> 24) & 255;
	ptr[size++] = (val >> 16) & 255;
	ptr[size++] = (val >> 8) & 255;
	ptr[size++] = val & 255;
}

void PG_pkt::put_uint64(uint64_t val) {
	put_uint32(val >> 32);
	put_uint32((uint32_t)val);
}

void PG_pkt::put_bytes(const void *data, int len) {
	make_space(len);
	memcpy(ptr + size, data, len);
	size += len;
}

void PG_pkt::put_string(const char *str) {
	int len = strlen(str);
	put_bytes(str, len + 1);
}


void PG_pkt::start_packet(int type) {
	assert(type < 256);
	put_char(type);
	put_uint32(0); // this is a space reserved for the packet length
}

void PG_pkt::finish_packet() {
	uint8_t* pos = NULL;
	unsigned len = 0;

	if (multiple_pkt_mode == false) {
		pos = (uint8_t*)ptr + 1; // the first byte after the packet type
		len = size - 1; // the length of the packet minus the packet type byte
	} else {

		if (pkt_offset.empty() == false) {
			const unsigned int offset = pkt_offset.back();
			pos = (uint8_t*)ptr + offset + 1;
			len = (size - offset) - 1;
		}
	}

	*pos++ = (len >> 24) & 255;
	*pos++ = (len >> 16) & 255;
	*pos++ = (len >> 8) & 255;
	*pos++ = len & 255;
}

void PG_pkt::write_generic(int type, const char *pktdesc, ...) {
	va_list ap;
	const char *adesc = pktdesc;

	if (multiple_pkt_mode)
		pkt_offset.push_back(size);

	start_packet(type);
	va_start(ap, pktdesc);
	while (*adesc) {
		switch (*adesc) {
			case 'c': // char/byte
				put_char(va_arg(ap, int));
				break;
			case 'h': // uint16
				put_uint16(va_arg(ap, int));
				break;
			case 'i': // uint32
				put_uint32(va_arg(ap, int));
				break;
			case 'q': // uint64
				put_uint64(va_arg(ap, uint64_t));
				break;
			case 's': // Cstring
				put_string(va_arg(ap, char *));
				break;
			case 'b': // bytes
				{
					uint8_t *bin = va_arg(ap, uint8_t *);
					int len = va_arg(ap, int);
					put_bytes(bin, len);
				}
				break;
			default:
				assert(0);
				break;
		}
		adesc++;
	}
	va_end(ap);

	finish_packet();
}

void PG_pkt::write_RowDescription(const char *tupdesc, ...) {
	va_list ap;
	int ncol = strlen(tupdesc);

	start_packet('T');

	put_uint16(ncol);

	va_start(ap, tupdesc);
	for (int i = 0; i < ncol; i++) {
		char * name = va_arg(ap, char *);

		/* Fields: name, reloid, colnr, oid, typsize, typmod, fmt */
		put_string(name);
		put_uint32(0);
		put_uint16(0);
		const char c = tupdesc[i];
		switch (c) {
			case 's':
				put_uint32(TEXTOID);
				put_uint16(-1);
				break;
			case 'b':
				put_uint32(BYTEAOID);
				put_uint16(-1);
				break;
			case 'i':
				put_uint32(INT4OID);
				put_uint16(4);
				break;
			case 'q':
				put_uint32(INT8OID);
				put_uint16(8);
				break;
			case 'N':
				put_uint32(NUMERICOID);
				put_uint16(-1);
				break;
			case 'T':
				put_uint32(TEXTOID);
				put_uint16(-1);
				break;
			default:
				assert(0);
				break;
		}
		put_uint32(-1);
		put_uint16(0);
	}
	va_end(ap);

	/* set correct length */
	finish_packet();
}


void SQLite3_to_Postgres(PtrSizeArray *psa, SQLite3_result *result, char *error, int affected_rows, const char *query_type) {
	assert(psa != NULL);
	const char *fs = strchr(query_type, ' ');
	int qtlen = strlen(query_type);
	if (fs != NULL) {
		qtlen = (fs - query_type) + 1;
	}
	char buf[qtlen];
	memcpy(buf,query_type, qtlen-1);
	buf[qtlen-1] = 0;
	{
		char *s = buf;
		while (*s) {
			*s = toupper((unsigned char) *s);
			s++;
		}
	}
	if (result) {
		int ncol = result->columns;
		PG_pkt pkt(64);
		pkt.start_packet('T');
		pkt.put_uint16(ncol);
		for (int i=0; i < ncol ; i++) {
			char *name = result->column_definition[i]->name;
			pkt.put_string(name);
			pkt.put_uint32(0);
			pkt.put_uint16(0);
			pkt.put_uint32(TEXTOID); // we add all columns as TEXT
			pkt.put_uint16(-1);
			pkt.put_uint32(-1);
			pkt.put_uint16(0);
		}
		pkt.finish_packet();
		pkt.to_PtrSizeArray(psa);
		for (int r=0; r<result->rows_count; r++) {
			//PG_pkt pkt(128);
			pkt.start_packet('D');
			pkt.put_uint16(ncol);
			for (int i=0; i < ncol; i++) {
				const char *val = result->rows[r]->fields[i];
				if (val != NULL) {
					int len = result->rows[r]->sizes[i];
					pkt.put_uint32(len);
					pkt.put_bytes(val, len);
				} else {
					pkt.put_uint32(-1); // NULL
				}
			}
			pkt.finish_packet();
			pkt.to_PtrSizeArray(psa);
		}

		if (strcmp(buf,"SELECT") == 0) {
			char tmpbuf[128];
			sprintf(tmpbuf,"%s %d", buf, result->rows_count);
			pkt.write_generic('C', "s", tmpbuf);
		} else {
			pkt.write_CommandComplete(buf);
		}
		pkt.to_PtrSizeArray(psa);
		pkt.write_ReadyForQuery();
		pkt.to_PtrSizeArray(psa);
	} else { // no resultset
		PG_pkt pkt(64);
		if (error) {
			// there was an error
			// the SQLSTATE says what went wrong (authnull_admin_error.h); it was 28000 for everything
			pkt.write_generic('E', "cscscscsc",
				'S', "ERROR",
				'V', "ERROR",
				'C', authnullAdminSqlState(error),
				'M', error, 0);
/*
			if (strcmp(error,(char *)"database is locked")==0) {
				pkt.write_generic('E',
				myprot->generate_pkt_ERR(true,NULL,NULL,sid,1205,(char *)"HY000",error);
			} else {
				myprot->generate_pkt_ERR(true,NULL,NULL,sid,1045,(char *)"28000",error);
			}
*/
			// see https://www.postgresql.org/docs/current/protocol-message-formats.html
		} else {
			char tmpbuf[128];
			if (strcmp(buf,"INSERT") == 0) {
				sprintf(tmpbuf,"%s 0 %d", buf, affected_rows);
				pkt.write_generic('C', "s", tmpbuf);
			} else if (strcmp(buf,"UPDATE") == 0 || strcmp(buf,"DELETE") == 0) {
				sprintf(tmpbuf,"%s %d", buf, affected_rows);
				pkt.write_generic('C', "s", tmpbuf);
			} else {
				pkt.write_CommandComplete(buf);
			}
		}
		pkt.to_PtrSizeArray(psa);
		pkt.write_ReadyForQuery();
		pkt.to_PtrSizeArray(psa);
	}
}
// PgSQL_Protocol.cpp

// PgSQL_Protocol.cpp

#include <syslog.h>
#include <stdarg.h>
#include <algorithm>
#include <string.h>

void PG_pkt::write_DataRow(const char *tupdesc, ...) {
    if (ptr == NULL)
        return;

    va_list argList;
    va_start(argList, tupdesc);

    unsigned short ncol = 0;
    if (tupdesc) {
        ncol = strlen(tupdesc);
    }

    put_char('D');
    put_uint32(0); // Placeholder for length

    put_uint16(ncol);

    for (int i = 0; i < ncol; i++) {
        const char *val = va_arg(argList, const char *);
        int len = 0;
        if (val) {
            len = strlen(val);
            put_uint32(len);
            put_bytes(val, len);
        } else {
            put_uint32(-1);
        }
    }

    va_end(argList);

    // Go back and fill in the correct length
    unsigned int current_pos = this->size; // Use 'size' instead of 'pos'
    this->size = 1;
    put_uint32(current_pos - 1);
    this->size = current_pos;

    syslog(LOG_INFO, "PG_pkt::write_DataRow: Finished packet, size=%u", size);
}
PtrSize_t * PG_pkt::get_PtrSize(unsigned c) {
	PtrSize_t * pkt = (PtrSize_t *)malloc(sizeof(PtrSize_t));
	pkt->ptr = ptr;
	pkt->size = size;
	capacity = l_near_pow_2(c);
	size = 0;
	ptr = (char *)malloc(capacity);
	return pkt;
}

void PG_pkt::to_PtrSizeArray(PtrSizeArray *psa, unsigned c) {
    psa->add(ptr, size);
    syslog(LOG_INFO, "PG_pkt::to_PtrSizeArray: Added packet to psa. size=%u, ptr=%p, psa->len=%u", 
           size, ptr, psa->len);  // CRITICAL LOGGING
    size = 0;
    if (c != 0) {
        capacity = l_near_pow_2(c);
        ptr = (char *)malloc(capacity);
    } else {
        capacity = 0;
        ptr = NULL;
    }
}

bool PgSQL_Protocol::generate_pkt_initial_handshake(bool send, void** _ptr, unsigned int* len, uint32_t* _thread_id, bool deprecate_eof_active) {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Generating handshake pkt\n");

	PG_pkt pgpkt{};

	const int type = 'R';

	uint32_t thread_id = __sync_fetch_and_add(&glovars.thread_id, 1);
	if (thread_id == 0) {
		thread_id = __sync_fetch_and_add(&glovars.thread_id, 1); // again!
	}
	*_thread_id = thread_id;

	switch ((AUTHENTICATION_METHOD)pgsql_thread___authentication_method) {

	case AUTHENTICATION_METHOD::NO_PASSWORD:
		pgpkt.write_generic(type, "i", PG_PKT_AUTH_OK);
		break;
	case AUTHENTICATION_METHOD::CLEAR_TEXT_PASSWORD:
		pgpkt.write_generic(type, "i", PG_PKT_AUTH_PLAIN);
		break;
	case AUTHENTICATION_METHOD::MD5_PASSWORD:
		memset((*myds)->tmp_login_salt, 0, sizeof((*myds)->tmp_login_salt));
		if (RAND_bytes((*myds)->tmp_login_salt, sizeof((*myds)->tmp_login_salt)) != 1) {
			// Fallback method: using a basic pseudo-random generator
			srand((unsigned int)time(NULL));  
			for (int i = 0; i < sizeof((*myds)->tmp_login_salt); i++) {
				(*myds)->tmp_login_salt[i] = rand() % 256;  
			}
		}
		pgpkt.write_generic(type, "ib", PG_PKT_AUTH_MD5, (*myds)->tmp_login_salt, sizeof((*myds)->tmp_login_salt));
		break;
	case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256:
		pgpkt.write_generic(type, "iss", PG_PKT_AUTH_SASL, "SCRAM-SHA-256", "");
		break;
	case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS:
		pgpkt.write_generic(type, "iss", PG_PKT_AUTH_SASL, "SCRAM-SHA-256-PLUS", "");
		break;
	default:
		assert(0);
	}

	(*myds)->auth_method = (AUTHENTICATION_METHOD)pgsql_thread___authentication_method;
	(*myds)->auth_next_pkt_type = 'p';

	if (send == true) {
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
		(*myds)->DSS = STATE_SERVER_HANDSHAKE;
		(*myds)->sess->status = CONNECTING_CLIENT;
	}
	//if (len) { *len = size; }
	//if (_ptr) { *_ptr = (void*)ptr; }

	return true;
}

/*
 * @brief Reads and converts a big endian 32-bit unsigned integer from the provided packet buffer into the destination pointer.
 *
 * This function is used to extract the big endian 32-bit unsigned integer value at the specified position in a given
 * packet buffer, and stores it in the destination pointer passed as an argument.
 *
 * @param[in] pkt A pointer to the start of the input packet buffer from which to read the 32-bit integer.
 *
 * @param[out] dst_p A pointer where the extracted big endian 32-bit unsigned integer value will be stored.
 */
static inline bool get_uint32be(unsigned char* pkt, uint32_t* dst_p)
{
	int read_pos = 0;
	unsigned a, b, c, d;

	a = pkt[read_pos++];
	b = pkt[read_pos++];
	c = pkt[read_pos++];
	d = pkt[read_pos++];
	*dst_p = (a << 24) | (b << 16) | (c << 8) | d;
	return true;
}


/**
 * @brief Extracts a 16-bit unsigned integer from a packet and stores it in the provided destination pointer.
 *
 * This function reads two bytes from the packet `pkt` starting from the beginning, interprets them as a big-endian unsigned 16-bit integer,
 * and stores the result into the memory location pointed to by `dst_p`. It consistently returns true to indicate successful execution.
 *
 * @param pkt Pointer to the packet data (array of unsigned chars) from which the 16-bit integer will be extracted.
 *             The caller must ensure this pointer is valid and points to at least two bytes of data.
 * @param dst_p Pointer to a uint16_t variable where the extracted integer will be stored. The caller must ensure that
 *             this pointer is valid and points to a uint16_t variable.
 *
 * @return Always returns true to indicate success.
 *
 * @note This function uses big-endian byte order (network byte order) for interpreting the packet data.
 *       It is assumed that the packet buffer `pkt` contains at least two bytes (the size of a uint16_t).
 *       The function uses post-increment to move the reading position after extracting each byte.
 */
static inline bool get_uint16be(unsigned char* pkt, uint16_t* dst_p)
{
	int read_pos = 0; ///< Current read position in the buffer.
	unsigned a, b;

	// Read the two bytes from the buffer
	a = pkt[read_pos++]; ///< First byte read from the buffer.
	b = pkt[read_pos++]; ///< Second byte read from the buffer.
	*dst_p = (a << 8) | b;
	return true;
}

bool PgSQL_Protocol::get_header(unsigned char* pkt, unsigned int pkt_len, pgsql_hdr* hdr) {
	unsigned int type;
	uint32_t len;
	unsigned int got;
	unsigned int avail;
	uint16_t len16;
	uint8_t type8;
	uint32_t code;
	//const uint8_t* ptr;

	unsigned int read_pos = 0;

	if (pkt_len < NEW_HEADER_LEN) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Packet received is less than %d bytes\n", NEW_HEADER_LEN);
		return false;
	}

	// below check is not needed 
	//if (read_pos + 1 > pkt_len) {
	//	return false;
	//}
	//

	type8 = pkt[read_pos++];
	type = type8;

	if (type != 0) {
		/*
		 * Regular (v3) packet, starts with type byte and
		 * 4-byte length.
		 */

		if (read_pos + 4 > pkt_len)
			return false;

		 /* wire length does not include type byte */
		if (!get_uint32be(pkt + read_pos, &len))
			return false;
		read_pos+=4;
		len++;
		got = NEW_HEADER_LEN;
	}
	else {
		/*
		 * Startup/special (formerly v2) packet, formally
		 * starts with 4-byte length.  We assume the first
		 * byte is zero because in current use they shouldn't
		 * be that long to have more than zero in the MSB.
		 */

		 // below check is not needed 
		 //if (read_pos + 1 > pkt_len) {
		 //	return false;
		 //}
		 //

		 /* second byte should also be zero */
		type8 = pkt[read_pos++];

		if (type8 != 0) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Unknown special packet\n");
			return false;
		}

		/* don't tolerate partial pkt */
		if ((pkt_len - read_pos) < OLD_HEADER_LEN - 2) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Special packet is less than %d bytes\n", OLD_HEADER_LEN);
			return false;
		}

		if (read_pos + 2 > pkt_len)
			return false;

		if (!get_uint16be(pkt + read_pos, &len16))
			return false;

		read_pos += 2;
		len = len16;

		/* 4-byte code follows */
		if (!get_uint32be(pkt + read_pos, &code))
			return false;

		read_pos += 4;

		if (code == PG_PKT_CANCEL) {
			type = PG_PKT_CANCEL;
		}
		else if (code == PG_PKT_SSLREQ) {
			type = PG_PKT_SSLREQ;
		}
		else if (code == PG_PKT_GSSENCREQ) {
			type = PG_PKT_GSSENCREQ;
		}
		else if ((code >> 16) == 3 && (code & 0xFFFF) < 2) {
			type = PG_PKT_STARTUP;
		}
		else if (code == PG_PKT_STARTUP_V2) {
			type = PG_PKT_STARTUP_V2;
		}
		else {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "unknown special pkt: len=%u code=%u\n", len, code);
			return false;
		}
		got = OLD_HEADER_LEN;
	}

	/* don't believe nonsense */
	if (len < got || len > 2147483647)
		return false;

	/* store pkt info */
	hdr->type = type;
	hdr->len = len;

	/* fill pkt with only data for this packet */
	if (len > pkt_len - read_pos) {
		avail = pkt_len - read_pos;
	}
	else {
		avail = len;
	}

	hdr->data.ptr = pkt + read_pos;
	hdr->data.size = avail;
	read_pos += avail;

	if (read_pos > pkt_len)
		return false;

	return true;
}

unsigned int get_string(const char* data, unsigned int len, const char** dst_p)
{
	const char* res = data;
	const char* nul = (const char*)memchr(res, 0, len);
	if (!nul)
		return 0;
	*dst_p = res;
	return (nul + 1 - data);
}

void PgSQL_Protocol::load_conn_parameters(pgsql_hdr* pkt, bool startup)
{
	const char* key, * val;
	unsigned int read_pos = 0;

	while (1) {

		int pos = get_string(((const char*)pkt->data.ptr) + read_pos, pkt->data.size - read_pos, &key);
		if (pos == 0) return;

		read_pos += pos;

		pos = get_string(((const char*)pkt->data.ptr) + read_pos, pkt->data.size - read_pos, &val);
		if (pos == 0) return;

		read_pos += pos;

		//slog_debug(server, "S: param: %s = %s", key, val);
		if (!(*myds)->myconn->conn_params.set_value(key, val)) {
			// Not kept: ProxySQL does not forward startup settings to the backend (its connections
			// are opened from its own conninfo), so an unknown one is dropped. The value is not logged.
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Session=%p , DS=%p. startup parameter '%s' ignored\n", (*myds)->sess, (*myds), key);
		}
	}
}

bool PgSQL_Protocol::process_startup_packet(unsigned char* pkt, unsigned int len, bool& ssl_request) {
	
	ssl_request = false;
	pgsql_hdr hdr{};
	if (!get_header(pkt, len, &hdr)) {
		return false;
	}

	if (hdr.type == PG_PKT_SSLREQ) {
		const bool have_ssl = pgsql_thread___have_ssl;
		char* ssl_supported = (char*)malloc(1);
		*ssl_supported = have_ssl ? 'S' : 'N';
		(*myds)->PSarrayOUT->add((void*)ssl_supported, 1);
		(*myds)->sess->writeout();
		(*myds)->encrypted = have_ssl;
		ssl_request = true;
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. SSL_REQUEST:'%c'\n", (*myds)->sess, (*myds), *ssl_supported);
		return true;
	}

	//PG_PKT_STARTUP_V2 not supported
	if (hdr.type != PG_PKT_STARTUP) {
		return false;
	}

	load_conn_parameters(&hdr, true);

	const unsigned char* user = (unsigned char*)(*myds)->myconn->conn_params.get_value(PG_USER);

	if (!user || *user == '\0') {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p. no username supplied.\n", (*myds), (*myds)->sess);
		generate_error_packet(true, false, "no username supplied", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
		return false;
	}

	(*myds)->DSS = STATE_SERVER_HANDSHAKE;

	return true;
}

char* extract_password(const pgsql_hdr* hdr, uint32_t* len) {
	char* pass = NULL;
	uint32_t pass_len = hdr->data.size;

	if (pass_len == 0) 
		return NULL;

	pass = (char*)malloc(pass_len + 1);
	memcpy(pass, hdr->data.ptr, pass_len);
	pass[pass_len] = 0;

	if (pass_len) {
		if (pass[pass_len - 1] == 0) {
			pass_len--; // remove the extra 0 if present
		}
	}

	if (len) *len = pass_len;
	return pass;
}
#include <unordered_map>
#include <mutex>
#include <string>
#include <random>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <curl/curl.h>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

// Global data structures for user access control and session management
std::unordered_map<std::string, std::vector<std::string>> user_database_access2;
std::unordered_map<std::string, std::string> session_to_usertype2;
std::unordered_map<std::string, std::map<std::string, std::vector<std::string>>> usertype_masking_policies2;
std::unordered_map<std::string, std::unordered_map<std::string, std::vector<std::string>>> user_database_privileges2;
std::unordered_map<std::string, std::string> session_extra_data_map2;


// AuthNull configuration variables
int authnull_org_id2;
int authnull_tenant_id2;
std::string authnull_api_url2;
// The proxy's own address, sent as database_host. Empty means the local end of each client's
// connection (see authnull_net.h).
std::string authnull_proxy_address2;
// What to do when a session's restricted backend role is not in pgsql_users; see authnull_backend_role.h.
std::string authnull_backend_roles2;
// Service logins only over TLS (authnull_auth.h, authnullServiceNeedsTLS); on unless turned off.
bool authnull_service_require_tls2 = true;
// How the call to authn-service is secured, and why api_url may not be used (empty: it may); see
// authnull_tls.h.
AuthnullTlsSettings authnull_tls2;
std::string authnull_api_url_problem2;

/**
 * @brief Generate a unique session ID
 * @return Random session ID as string
 */
std::string generateSessionID2() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(100000, 999999);
    return std::to_string(dist(gen));
}

/**
 * @brief Get public IP address of the server
 * @return IP address as string
 */

/**
 * @brief Helper function to convert byte array to hex string
 */
std::string bytes_to_hex2(const unsigned char* bytes, int len) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (int i = 0; i < len; ++i) {
        ss << std::setw(2) << static_cast<int>(bytes[i]);
    }
    return ss.str();
}


/**
 * @brief Load AuthNull configuration from config file
 */
const char* get_auth_method_string(AUTHENTICATION_METHOD method) {
    switch (method) {
        case AUTHENTICATION_METHOD::NO_PASSWORD: return "NO_PASSWORD";
        case AUTHENTICATION_METHOD::CLEAR_TEXT_PASSWORD: return "CLEAR_TEXT_PASSWORD";
        case AUTHENTICATION_METHOD::MD5_PASSWORD: return "MD5_PASSWORD";
        case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256: return "SASL_SCRAM_SHA_256";
        case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS: return "SASL_SCRAM_SHA_256_PLUS";
        default: return "UNKNOWN_METHOD";
    }
}

#include <cstdlib>
#include <climits>
#include <cerrno>
#include "authnull_masking.h"
// authnullEnvOrConf reads a setting from the environment first, falling back to proxysql.cnf.
//
// WHY THE ENVIRONMENT WINS
//
// api_url, org_id and tenant_id are per-DEPLOYMENT values. Baking them into proxysql.cnf means the
// same file cannot be shipped to two environments, and it has already gone wrong: the live config on
// the on-prem box pointed at https://onprem.prod.authnull.com -- a hostname with no vhost, so every
// MFA call 404'd -- with org_id = 1 on a deployment whose only organisation is 2. Two independent
// misconfigurations in three lines, both invisible until a login failed.
//
// An environment variable can be set by whatever orchestrates the proxy, alongside the rest of the
// deployment's settings, instead of being edited by hand on each VM.
//
// The config file remains the fallback so existing installations keep working untouched.
static std::string authnullEnvOrConf(const char *env, const char *section, const char *key,
                                    const std::string &fallback) {
    const char *v = getenv(env);
    if (v != nullptr && *v != '\0') {
        return std::string(v);
    }
    return GloVars.confFile->get_string(section, key, fallback);
}

static int authnullEnvOrConfInt(const char *env, const char *section, const char *key, int fallback) {
    const char *v = getenv(env);
    if (v != nullptr && *v != '\0') {
        errno = 0;
        char *end = nullptr;
        long parsed = strtol(v, &end, 10);
        // A non-numeric value is a configuration error, not a reason to silently use the file: an
        // operator who set AUTHNULL_ORG_ID=two needs to be told, not quietly given org 0.
        if (errno == 0 && end != nullptr && *end == '\0' && parsed > 0 && parsed <= INT_MAX) {
            return (int)parsed;
        }
        syslog(LOG_ERR, "[authnull] %s='%s' is not a positive integer; falling back to proxysql.cnf", env, v);
    }
    return GloVars.confFile->get_int(section, key, fallback);
}

void loadAuthNullConfig2() {
    authnull_org_id2 = authnullEnvOrConfInt("AUTHNULL_ORG_ID", "authnull", "org_id", 0);
    authnull_tenant_id2 = authnullEnvOrConfInt("AUTHNULL_TENANT_ID", "authnull", "tenant_id", 0);
    authnull_api_url2 = authnullEnvOrConf("AUTHNULL_API_URL", "authnull", "api_url", "");
    authnull_proxy_address2 = authnullEnvOrConf("AUTHNULL_PROXY_ADDRESS", "authnull", "proxy_address", "");
    authnull_backend_roles2 = authnullEnvOrConf("AUTHNULL_BACKEND_ROLES", "authnull", "backend_roles", "prefer");
    authnull_service_require_tls2 = authnullParseBool(authnullEnvOrConf("AUTHNULL_SERVICE_REQUIRE_TLS", "authnull", "service_require_tls", "true"), true);
    authnull_tls2.verify = authnullParseBool(authnullEnvOrConf("AUTHNULL_TLS_VERIFY", "authnull", "tls_verify", "true"), true);
    authnull_tls2.ca_file = authnullEnvOrConf("AUTHNULL_CA_FILE", "authnull", "ca_file", "");
    authnull_tls2.allow_insecure_http = authnullParseBool(
        authnullEnvOrConf("AUTHNULL_ALLOW_INSECURE_HTTP", "authnull", "allow_insecure_http", "false"), false);
    authnull_api_url_problem2 = authnull_api_url2.empty() ? "" : authnullApiUrlProblem(authnull_api_url2, authnull_tls2);
    // The proxy's own credential to authn-service (authnull_caller_token.h).
    authnullConfigureCaller(authnullEnvOrConf("AUTHNULL_CLIENT_ID", "authnull", "client_id", ""),
                            authnullEnvOrConf("AUTHNULL_CLIENT_SECRET", "authnull", "client_secret", ""),
                            authnullEnvOrConf("AUTHNULL_TOKEN_URL", "authnull", "token_url", ""), authnull_tls2);
    if (!authnull_api_url_problem2.empty()) {
        syslog(LOG_ERR, "[authnull] %s (api_url='%s'); all MFA-gated logins will be denied", authnull_api_url_problem2.c_str(), authnull_api_url2.c_str());
    }
    if (!authnull_tls2.verify && authnullUrlScheme(authnull_api_url2) == AuthnullUrlScheme::Https) {
        syslog(LOG_WARNING, "[authnull] tls_verify = false: authn-service's certificate is NOT checked, so anyone on the network path can answer for it. Use ca_file for a private CA instead.");
    }
    // get_int/get_string swallow a missing [authnull] section and hand back the default,
    // so an unconfigured proxy would otherwise fail every login with only a curl error.
    if (authnull_api_url2.empty() || authnull_org_id2 == 0 || authnull_tenant_id2 == 0) {
        syslog(LOG_ERR, "[authnull] configuration incomplete -- set AUTHNULL_API_URL / AUTHNULL_ORG_ID / AUTHNULL_TENANT_ID in the environment, or an [authnull] section in proxysql.cnf (org_id=%d tenant_id=%d api_url='%s'); all MFA-gated logins will be denied",
            authnull_org_id2, authnull_tenant_id2, authnull_api_url2.c_str());
    }
}

/**
 * @brief cURL write callback
 */
size_t WriteCallback2(void *contents, size_t size, size_t nmemb, std::string *output) {
    size_t totalSize = size * nmemb;
    output->append((char *)contents, totalSize);
    return totalSize;
}

EXECUTION_STATE PgSQL_Protocol::process_handshake_response_packet(unsigned char* pkt, unsigned int len) {
#ifdef DEBUG
	//if (dump_pkt) { __dump_pkt(__func__, pkt, len); }
#endif
	openlog("AuthSQL", LOG_PID, LOG_DAEMON);
	char* user = NULL;
	char* pass = NULL;

	char* password = NULL;
	//char* db = NULL;
	char* attributes = NULL;
	void* sha1_pass = NULL;
	int max_connections;
	int default_hostgroup = -1;
	enum proxysql_session_type session_type = (*myds)->sess->session_type;
	bool using_password = false;
	bool transaction_persistent = true;
	bool fast_forward = false;
	bool _ret_use_ssl = false;
	EXECUTION_STATE ret = EXECUTION_STATE::FAILED;

	pgsql_hdr hdr{};
	if (!get_header(pkt, len, &hdr)) {
		return EXECUTION_STATE::FAILED;
	}

	assert((hdr.data.size - 1) > 0);

	if (hdr.type != (*myds)->auth_next_pkt_type) {
		return EXECUTION_STATE::FAILED;
	}

	user = (char*)(*myds)->myconn->conn_params.get_value(PG_USER);
    std::string full_username;
    size_t comma_pos;
    std::string clean_user;
	std::string pass2;
    std::string extra_data;
    std::string session_idp;
	std::string username;
	uint32_t thread_session_i;
	// The restricted role this session connects to Postgres as, when there is one (set after MFA
	// approval; see authnull_backend_role.h). Empty: the policy's own role, as before.
	std::string backend_user;
	char* backend_password = NULL;

    if (!user || *user == '\0') {
        proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Client password pkt before startup packet.\n", (*myds), (*myds)->sess, user);
        generate_error_packet(true, false, "client password pkt before startup packet", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
        goto __exit_process_pkt_handshake_response;
    }

    full_username = std::string(user);
    // The pass after an MFA push answers: user was trimmed in place on the first pass, so the name
    // as the client sent it was kept (authnull_mfa_call.h).
    if (!(*myds)->sess->authnull_mfa_username.empty()) {
        full_username = (*myds)->sess->authnull_mfa_username;
    }
    comma_pos = full_username.find(',');
	if (comma_pos == std::string::npos || comma_pos == full_username.length() - 1) {
		syslog(LOG_ERR, "[ERROR] Invalid username format for: %s", full_username.c_str());
		std::cout << "[ERROR] Invalid username format! Expected '<username>,<extra_data>'. Closing connection.\n";
		ret = EXECUTION_STATE::FAILED;
		goto __exit_process_pkt_handshake_response;
	}
    clean_user = full_username.substr(0, comma_pos);
    extra_data = full_username.substr(comma_pos + 1);
    
    username = clean_user;
    thread_session_i = (*myds)->sess->thread_session_id;
	session_extra_data_map[clean_user + "_" + std::to_string(thread_session_i)] = extra_data;
	strncpy(user, clean_user.c_str(), clean_user.length());
	user[clean_user.length()] = '\0'; 
	password = GloPgAuth->lookup((char*)user, USERNAME_FRONTEND, &_ret_use_ssl, &default_hostgroup, &transaction_persistent, &fast_forward, &max_connections, &sha1_pass, &attributes);

	if (password) {
#ifdef DEBUG
		char* tmp_pass = strdup(password);
		int lpass = strlen(tmp_pass);
		for (int i = 2; i < lpass - 1; i++) {
			tmp_pass[i] = '*';
		}
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , username='%s' , password='%s'\n", (*myds), (*myds)->sess, user, tmp_pass);
		free(tmp_pass);
#endif // debug
		(*myds)->sess->default_hostgroup = default_hostgroup;
		//(*myds)->sess->default_schema = default_schema; // just the pointer is passed
		(*myds)->sess->user_attributes = attributes; // just the pointer is passed
		//(*myds)->sess->schema_locked = schema_locked;
		(*myds)->sess->transaction_persistent = transaction_persistent;
		(*myds)->sess->session_fast_forward = false; // default
		if ((*myds)->sess->session_type == PROXYSQL_SESSION_PGSQL) {
			(*myds)->sess->session_fast_forward = fast_forward;
		}
		(*myds)->sess->user_max_connections = max_connections;
	} else {

		if (
			((*myds)->sess->session_type == PROXYSQL_SESSION_ADMIN)
			||
			((*myds)->sess->session_type == PROXYSQL_SESSION_STATS)
			||
			((*myds)->sess->session_type == PROXYSQL_SESSION_SQLITE)
			) {
			if (strcmp((const char*)user, mysql_thread___monitor_username) == 0) {
				(*myds)->sess->default_hostgroup = STATS_HOSTGROUP;
				(*myds)->sess->default_schema = strdup((char*)"main"); // just the pointer is passed
				(*myds)->sess->schema_locked = false;
				(*myds)->sess->transaction_persistent = false;
				(*myds)->sess->session_fast_forward = false;
				(*myds)->sess->user_max_connections = 0;
				password = l_strdup(mysql_thread___monitor_password);
			}
		}
	}

	if (password) {
		syslog(LOG_INFO, "PostgreSQL Auth Method: %s", get_auth_method_string((*myds)->auth_method));
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s' , auth_method=%s\n", (*myds), (*myds)->sess, user, AUTHENTICATION_METHOD_STR[(int)(*myds)->auth_method]);
		switch ((*myds)->auth_method) {
		case AUTHENTICATION_METHOD::MD5_PASSWORD:
		{
			uint32_t pass_len = 0;
			pass = extract_password(&hdr, &pass_len);
			using_password = (pass_len > 0);
			
			if (pass_len) {
				if (pass[pass_len - 1] == 0) {
					pass_len--; // remove the extra 0 if present
				}
			}

			if (!pass || *pass == '\0') {
				proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Empty password returned by client.\n", (*myds), (*myds)->sess, user);
				generate_error_packet(true, false, "empty password returned by client", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
				break;
			}

			unsigned char md5_digest[MD5_DIGEST_LENGTH];
			char md5_string[MD5_DIGEST_LENGTH * 2 + sizeof((*myds)->tmp_login_salt)];
			MD5_CTX md5_context;
			// needs to be precalculated and stored in DB
			MD5_Init(&md5_context);
			MD5_Update(&md5_context, password, strlen(password));
			MD5_Update(&md5_context, user, strlen(user));
			MD5_Final(md5_digest, &md5_context);
			for (int i = 0; i < MD5_DIGEST_LENGTH; i++) {
				sprintf(&md5_string[i * 2], "%02x", (unsigned int)md5_digest[i]);
			}
			//
			memcpy(md5_string+(MD5_DIGEST_LENGTH*2), (*myds)->tmp_login_salt, sizeof((*myds)->tmp_login_salt));
			MD5_Init(&md5_context);
			MD5_Update(&md5_context, md5_string, (MD5_DIGEST_LENGTH*2)+sizeof((*myds)->tmp_login_salt));
			MD5_Final(md5_digest, &md5_context);
			memcpy(md5_string, "md5", 3);
			for (int i = 0, j = 3;  i < MD5_DIGEST_LENGTH; i++, j+=2) {
				sprintf(&md5_string[j], "%02x", (unsigned int)md5_digest[i]);
			}

			if (strlen(md5_string) == pass_len && strcmp(md5_string, pass) == 0) {
				syslog(LOG_DEBUG, "Row Data: Processing 1");
				ret = EXECUTION_STATE::SUCCESSFUL;
			}
		}
		break;
		case AUTHENTICATION_METHOD::CLEAR_TEXT_PASSWORD:
		{
			uint32_t pass_len = 0;
			pass = extract_password(&hdr, &pass_len);
			using_password = (pass_len > 0);

			if (!pass || *pass == '\0') {
				proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Empty password returned by client.\n", (*myds), (*myds)->sess, user);
				generate_error_packet(true, false, "empty password returned by client", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
				break;
			}
			if (user) {
				if (!authnullRequiresMFA(session_type, PROXYSQL_SESSION_PGSQL, clean_user)) {
					// ProxySQL's own interfaces (admin 6132, stats) follow the normal password check:
					// keep the password the client supplied rather than an MFA-sourced one. Without
					// this, pass2 stays empty and the comparison below is against "".
					//
					// Decided by SESSION TYPE, never by username. This used to be clean_user == "admin",
					// which also exempted a database role named "admin" on the client port (6133): it
					// reached the database with its password alone. See authnull_auth.h.
					//
					// std::string(pass) not (pass, pass_len): CLEAR_TEXT_PASSWORD does not trim
					// the trailing NUL the way the MD5 branch above does, and pass is
					// NUL-terminated (the MD5 branch strcmp()s it).
					pass2 = std::string(pass);
				} else {
					loadAuthNullConfig2();
					std::string db_name = "default_db";
					const char* db = (*myds)->myconn->conn_params.get_value(PG_DATABASE);
					if (db != nullptr) {
						db_name = std::string(db);
					}
					uint32_t thread_session_i = (*myds)->sess->thread_session_id;
					// userIp is the CLIENT and database_host the PROXY, as on the MySQL path. This path
					// used to send them the other way round -- the proxy's public address (from an
					// api.ipify.org lookup) as userIp -- so AuthNull's network conditions compared
					// the proxy instead of the user, and the MFA prompt named the client as the
					// gateway. See authnull_net.h.
					std::string client_ip = authnullPeerAddress((*myds)->fd);
					if (client_ip.empty() && (*myds)->addr.addr != nullptr) {
						client_ip = std::string(reinterpret_cast<char*>((*myds)->addr.addr));
					}
					std::string proxy_ip = authnullProxyAddress(authnull_proxy_address2, (*myds)->fd);
					std::string key = clean_user + "_" + std::to_string(thread_session_i);
					
					// Retrieve the stored extra data
					std::string extra_data;
					auto it = session_extra_data_map.find(key);
					if (it != session_extra_data_map.end()) {
						extra_data = it->second;
						syslog(LOG_INFO, "Found extra data for key %s", key.c_str());
					} else {
						syslog(LOG_WARNING, "Key %s not found in session_extra_data_map", key.c_str());
					}
					
					CURL* curl = nullptr;
					long http_code = 0;
					std::string response = "";
					struct curl_slist* headers = nullptr;

					// The push call blocks until the person answers (up to 90 s), so it is not made on
					// this worker thread, which serves other sessions too (authnull_mfa_call.h). The
					// first pass starts it and the login waits (PENDING_MFA); the pass after it answers
					// reads the answer here and goes on as before.
					std::shared_ptr<AuthnullMfaCall>& mfa_call = (*myds)->sess->authnull_mfa_call;
					AuthnullMfaAnswer mfa_answer;
					bool mfa_answered = false, mfa_waiting = false;
					if (mfa_call && mfa_call->done()) {
						mfa_answer = mfa_call->take();
						mfa_call.reset();
						(*myds)->sess->authnull_mfa_username.clear();
						mfa_answered = true;
					}

					try {
						// A service login's secret or token is its password: not without TLS (authnull_auth.h).
						if (authnullServiceNeedsTLS(extra_data, (*myds)->encrypted, authnull_service_require_tls2)) {
							(*myds)->sess->authnull_refusal = AUTHNULL_SERVICE_TLS_REFUSAL;
							throw std::runtime_error("service account login without TLS");
						}

						std::time_t epoch_time = std::time(nullptr);
						nlohmann::json requestData = {
							{"credentialType", "DATABASE"},
							{"requestId", ""},
							{"userIp", client_ip},
							{"orgId", authnull_org_id2},
							{"tenantId", authnull_tenant_id2},
							{"dbUser", clean_user},
							{"database_host", proxy_ip},
							{"hostname", db_name},
							{"databaseType", "postgres"},
							{"databaseName", db_name},
							{"token", extra_data},
							// This session's id, which the access log keeps, so the session ProxySQL's
							// process list shows can be named (authnull-service docs/DB-LIVE-SESSIONS.md).
							{"proxySessionId", thread_session_i},
							{"timestamp", epoch_time}
						};
						// A service account's secret is the client's cleartext password (authnull_login_answer.h).
						authnullAddServiceSecret(requestData, extra_data, pass);

						std::string json_payload = requestData.dump();
						if (!mfa_answered) {
						if (!mfa_call) {
						curl = curl_easy_init();
						if (!curl) {
							syslog(LOG_ERR, "[ERROR] CURL Initialization Failed!");
							throw std::runtime_error("CURL init failed");
						}
						headers = curl_slist_append(headers, "Content-Type: application/json");
						// This proxy's caller token, when it has a credential (authnull_caller_token.h).
						std::string caller_token = authnullAddCallerAuth(headers);
						// The call outlives this pass: its body is copied, and the answer goes to a
						// buffer the call owns.
						std::shared_ptr<std::string> body = std::make_shared<std::string>();

						curl_easy_setopt(curl, CURLOPT_URL, authnull_api_url2.c_str());
						curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
						curl_easy_setopt(curl, CURLOPT_POST, 1L);
						curl_easy_setopt(curl, CURLOPT_COPYPOSTFIELDS, json_payload.c_str());
						curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback2);
						curl_easy_setopt(curl, CURLOPT_WRITEDATA, body.get());
						// Off this thread, curl must not use signals for its timeouts.
						curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
						curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
						curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
						// do-authenticationV4 BLOCKS while the user approves the push (Okta/Duo).
						// Challenge TTL is 60s, so anything below that aborts before the user
						// can respond. 90s = 60s TTL + headroom. Connect timeout stays at 10s.
						curl_easy_setopt(curl, CURLOPT_TIMEOUT, 90L); // push-MFA challenge TTL (60s) + headroom
						curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
						// NOTE: CURLOPT_LOW_SPEED_TIME/LIMIT deliberately removed. While the user is
						// deciding on the push, zero bytes flow for up to 60s, so a 15s/50B-per-sec
						// floor aborted the request roughly 15s in - even earlier than the old 30s
						// CURLOPT_TIMEOUT. Do not reintroduce them on a blocking endpoint.
						// authn-service's answer decides the login and the request carries the user's
						// token, so the certificate is checked and the scheme can't change on a
						// redirect (authnull_tls.h). These were 0: anyone on the path could answer.
						if (!authnull_api_url_problem2.empty()) {
							throw std::runtime_error("[authnull] " + authnull_api_url_problem2);
						}
						{
							AuthnullCurlTls tls = authnullCurlTls(authnull_api_url2, authnull_tls2);
							curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, tls.verify_peer);
							curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, tls.verify_host);
							if (!tls.ca_file.empty()) {
								curl_easy_setopt(curl, CURLOPT_CAINFO, tls.ca_file.c_str());
							}
							curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, tls.protocols);
							curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, tls.protocols);
						}
						
						CURL* h = curl;
						struct curl_slist* hl = headers;
						// The call gives up once the session cancels it: the client went away, so
						// nobody will read the answer (authnull_curl_cancel.h).
						mfa_call = AuthnullMfaCall::start_cancellable([h, hl, body, caller_token](const std::atomic<bool>& cancelled) {
							AuthnullMfaAnswer a;
							a.caller_token = caller_token;
							authnullCurlCancelOn(h, &cancelled);
							a.curl_code = (int)curl_easy_perform(h);
							curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &a.http_code);
							a.body = std::move(*body);
							curl_easy_cleanup(h);
							curl_slist_free_all(hl);
							return a;
						});
						if (!mfa_call) {
							// Past the cap on logins waiting for a push: refuse rather than block.
							syslog(LOG_ERR, "[authnull] %d logins already waiting on an MFA push; refusing user '%s' db '%s'",
								AuthnullMfaCall::in_flight(), clean_user.c_str(), db_name.c_str());
							throw std::runtime_error("too many logins waiting on MFA");
						}
						curl = nullptr;   // the call owns the handle and the headers now
						headers = nullptr;
						(*myds)->sess->authnull_mfa_username = full_username;
						syslog(LOG_INFO, "[authnull] MFA push for user '%s' db '%s' sent; the login waits off-thread",
							clean_user.c_str(), db_name.c_str());
						}
						mfa_waiting = true;
						} else {
						if (mfa_answer.curl_code != CURLE_OK) {
							const char* why = mfa_answer.curl_code < 0 ? "the call did not run" : curl_easy_strerror((CURLcode)mfa_answer.curl_code);
							syslog(LOG_ERR, "[ERROR] CURL request failed: %s", why);
							throw std::runtime_error(std::string("CURL error: ") + why);
						}
						
						http_code = mfa_answer.http_code;
						response = std::move(mfa_answer.body);
						syslog(LOG_INFO, "HTTP Status Code: %ld", http_code);
						authnullCallerTokenRefused(mfa_answer.caller_token, http_code);
						
						if (http_code != 200) {
							syslog(LOG_ERR, "[ERROR] AuthNull API returned non-200 status: %ld", http_code);
							throw std::runtime_error("API returned non-200 status code");
						}

						// Parse JSON response
						json jsonResponse;
						try {
							jsonResponse = json::parse(response);
							syslog(LOG_INFO, "[INFO] Successfully parsed API response");
							syslog(LOG_DEBUG, "[DEBUG] Full API response: %s", response.c_str());
							
							// Invariant: HTTP 200 carrying isValid:false is a REFUSAL, not a transport
							// error. Anything that is not an explicit approval must deny.
							if (!jsonResponse.contains("isValid") || !jsonResponse["isValid"].is_boolean()
								|| jsonResponse["isValid"].get<bool>() != true) {
								// The message names the reason ("access to this database is blocked by
								// policy", "no policy describes access to this database", ...). Dumping the
								// whole response instead buried it in several hundred characters of empty
								// dit scaffolding, which is how a clear refusal came to look like noise.
								syslog(LOG_WARNING, "[WARNING] MFA refused by authn-service for user '%s' db '%s': %s (requestId=%s)",
									clean_user.c_str(), db_name.c_str(),
									jsonResponse.value("message", std::string("no message")).c_str(),
									jsonResponse.value("requestId", std::string("-")).c_str());
								(*myds)->sess->authnull_refusal = jsonResponse.value("message", std::string(""));
								throw std::runtime_error("Authentication refused by authn-service (isValid=false)");
							}

							// DO NOT LOG THE REQUEST OR THE RESPONSE BODY AT INFO.
							//
							// This used to be:
							//
							//	syslog(LOG_INFO, "MFA API Response: %s", response.c_str());
							//	syslog(LOG_INFO, "Request Sent: %s", requestData.dump(4).c_str());
							//
							// The second one is the problem. requestData carries {"token", extra_data} --
							// the session token the client supplied inside its username -- and that token
							// is a BEARER CREDENTIAL: it is what authn-service resolves to a user identity
							// in Redis, so anyone holding it can authenticate as that person through this
							// proxy until it expires. It was being written in full, pretty-printed, at
							// LOG_INFO, on every single database login.
							//
							// The response body was the historical reason to worry too, because it once
							// carried the AES-encrypted backend password. That is gone now, but logging
							// whole bodies at INFO is how the next secret added to either side ends up in
							// syslog without anyone deciding to put it there.
							//
							// What remains is what an operator actually needs to correlate a login with an
							// authn-service log line: who, which database, and the request id. The full
							// body is still available at LOG_DEBUG above for anyone debugging.
							syslog(LOG_INFO, "MFA approved for user '%s' db '%s' (requestId=%s)",
								clean_user.c_str(), db_name.c_str(),
								jsonResponse.value("requestId", std::string("-")).c_str());

							// Privilege/masking payload. Historically this arrived as the DID/VC verifiable
							// credential under ["credential"]["credentialSubject"]; the push-MFA endpoint is
							// expected to return the same shape built from the matched DATABASE policy.
							// Accept it at either location.
							const json* credential_ptr = nullptr;
							if (jsonResponse.contains("credential") && jsonResponse["credential"].is_object()
								&& jsonResponse["credential"].contains("credentialSubject")
								&& jsonResponse["credential"]["credentialSubject"].is_object()) {
								credential_ptr = &jsonResponse["credential"]["credentialSubject"];
							} else if (jsonResponse.contains("credentialSubject")
								&& jsonResponse["credentialSubject"].is_object()) {
								credential_ptr = &jsonResponse["credentialSubject"];
							}

							// An approval alone is not enough to open a session. Without the privilege and
							// field-masking mapping the session would run unrestricted and unmasked, so a
							// missing credentialSubject must DENY.
							if (credential_ptr == nullptr) {
								syslog(LOG_ERR, "[ERROR] MFA approved but response carries no credentialSubject; refusing session for user '%s' db '%s' (no privilege/masking mapping available)",
									clean_user.c_str(), db_name.c_str());
								throw std::runtime_error("MFA approved but no credentialSubject returned");
							}

							const json& credential = *credential_ptr;

							if (!credential.contains("databaseName") || !credential["databaseName"].is_string()) {
								syslog(LOG_ERR, "[ERROR] MFA approved but credentialSubject has no databaseName; refusing session for user '%s'", clean_user.c_str());
								throw std::runtime_error("MFA approved but credentialSubject has no databaseName");
							}

							std::string mfa_db = credential["databaseName"].get<std::string>();

							// Extract privileges
							std::vector<std::string> mfa_privileges;
							if (credential.contains("privilege") && credential["privilege"].is_array()) {
								mfa_privileges = credential["privilege"].get<std::vector<std::string>>();
							}
							if (mfa_privileges.empty()) {
								syslog(LOG_ERR, "[ERROR] MFA approved but no privileges returned for user '%s' db '%s'; refusing session", clean_user.c_str(), mfa_db.c_str());
								throw std::runtime_error("MFA approved but no privileges returned");
							}

							// Extract tables
							std::vector<std::string> mfa_tables;
							if (credential.contains("tables") && credential["tables"].is_array()) {
								mfa_tables = credential["tables"].get<std::vector<std::string>>();
							}

							// The masking policy has to be resolvable before the session is allowed.
							// Previously an absent fieldMasking object left usertype_masking_policies2 unset,
							// which silently served unmasked data for the whole session.
							if (!credential.contains("fieldMasking") || !credential["fieldMasking"].is_object()) {
								syslog(LOG_ERR, "[ERROR] MFA approved but credentialSubject has no fieldMasking object for user '%s' db '%s'; refusing session rather than serving unmasked data", clean_user.c_str(), mfa_db.c_str());
								throw std::runtime_error("MFA approved but no fieldMasking policy returned");
							}

							// THE BACKEND PASSWORD COMES FROM pgsql_users, NOT FROM THE MFA RESPONSE.
							//
							// This used to require credentialSubject.password, decrypt it with a
							// compiled-in AES key, and assign it to pass2. But look at what pass2 is
							// actually compared against, further down:
							//
							//	strcmp(password, pass)   where password = GloPgAuth->lookup(user, ...)
							//
							// GloPgAuth->lookup reads pgsql_users. So the credential password was never
							// delivering a secret -- it had to EQUAL the one already on file, and it
							// always did, because database-agent generates one value and writes it to
							// both places at provisioning time:
							//
							//	CREATE ROLE <user> WITH LOGIN PASSWORD '<pw>'            -- Postgres
							//	INSERT INTO pgsql_users (username, password, ...)        -- here
							//
							// It was an echo dressed as a credential. Removing it costs nothing and
							// removes a great deal: the secret no longer crosses the network on every
							// login, no longer lands in the "MFA API Response" syslog line below, and
							// the AES key that decrypted it -- committed in plaintext to two
							// repositories in two languages -- stops being load-bearing.
							//
							// What remains is the correct gate: the MFA response says APPROVED, and the
							// session then authenticates with the credential ProxySQL already holds.
							if (password == nullptr || *password == '\0') {
								syslog(LOG_ERR, "[ERROR] MFA approved for user '%s' db '%s' but no pgsql_users entry holds a backend password; refusing session. Has database-agent provisioned this role?", clean_user.c_str(), mfa_db.c_str());
								throw std::runtime_error("MFA approved but no backend credential on file");
							}
							std::string backend_pass(password);

							// THE RESTRICTED ROLE. For a READ and/or WRITE policy, connect to Postgres as
							// the role database-agent made with exactly those privileges on exactly these
							// tables, so the database refuses what the policy did not grant -- including
							// what no query-text check can see, such as a function that writes.
							//
							// The client still authenticated as clean_user (the comparison below is
							// unchanged); only the backend login differs. Everything this session reads
							// later is keyed by the session's username, so it is recorded under the role.
							std::string map_user = username;
							std::string role_name;
							if (authnullBackendRoleName(mfa_db, clean_user, mfa_privileges, mfa_tables, role_name)) {
								AuthnullBackendRoleMode mode = authnullParseBackendRoleMode(authnull_backend_roles2);
								if (mode != AuthnullBackendRoleMode::Off) {
									bool r_ssl = false, r_tp = true, r_ff = false;
									int r_hg = -1, r_mc = 0;
									char* rp = GloPgAuth->lookup((char*)role_name.c_str(), USERNAME_FRONTEND, &r_ssl, &r_hg, &r_tp, &r_ff, &r_mc, NULL, NULL);
									if (rp != nullptr && *rp != '\0') {
										backend_user = role_name;
										if (backend_password) free(backend_password);
										backend_password = rp;
										map_user = role_name;
										session_extra_data_map[role_name + "_" + std::to_string(thread_session_i)] = extra_data;
										syslog(LOG_INFO, "[authnull] user '%s' db '%s' connects as restricted role %s (%s)",
											clean_user.c_str(), mfa_db.c_str(), role_name.c_str(), json(mfa_privileges).dump().c_str());
									} else {
										if (rp) free(rp);
										if (mode == AuthnullBackendRoleMode::Enforce) {
											syslog(LOG_ERR, "[authnull] restricted role %s for user '%s' db '%s' is not provisioned and backend_roles=enforce; refusing session",
												role_name.c_str(), clean_user.c_str(), mfa_db.c_str());
											throw std::runtime_error("restricted backend role not provisioned");
										}
										syslog(LOG_WARNING, "[authnull] restricted role %s for user '%s' db '%s' is not provisioned; using the policy's role (backend_roles=prefer)",
											role_name.c_str(), clean_user.c_str(), mfa_db.c_str());
									}
								}
							}

							std::string key = map_user + "+" + db_name + "+" + std::to_string(thread_session_i);
							std::map<std::string, std::vector<std::string>> masking_policy;
							const json& fieldMasking = credential["fieldMasking"];
							for (auto& table : mfa_tables) {
								if (fieldMasking.contains(table) && fieldMasking[table].is_array()) {
									masking_policy[table] = fieldMasking[table].get<std::vector<std::string>>();
								} else {
									masking_policy[table] = {};
								}
							}

							// Publish the session mapping only once it is complete.
							user_database_access2[key] = {mfa_db};
							user_database_privileges2[map_user][mfa_db + "+" + std::to_string(thread_session_i)] = mfa_privileges;
							usertype_masking_policies2[key] = masking_policy;
							session_to_usertype2[std::to_string(thread_session_i)] = key;

							// The policy's session controls, if any: the thread's maintenance pass and the
							// query path end the session when it reaches them (authnull_session_limits.h).
							// Set or cleared on every login, so a reused id never inherits limits.
							{
								int max_minutes = 0, idle_minutes = 0;
								long long ends_s = 0;
								if (authnullSessionLimitFromJSON(credential, max_minutes, idle_minutes, ends_s)) {
									AuthnullSessionLimit limit;
									limit.started_s = (long long)time(nullptr);
									limit.max_minutes = max_minutes;
									limit.idle_minutes = idle_minutes;
									limit.ends_s = ends_s;
									authnullSessionLimits().set(thread_session_i, limit);
									syslog(LOG_INFO, "[authnull] session %u for %s on %s: max %d min, idle %d min (0 = no limit), access grant ends %lld (0 = none)",
										thread_session_i, username.c_str(), mfa_db.c_str(), max_minutes, idle_minutes, ends_s);
								} else {
									authnullSessionLimits().erase(thread_session_i);
								}
							}
							// Whether the policy asks for the session's statements to be recorded
							// (authnull_recording.h). Set on every login.
							(*myds)->sess->authnull_record = authnullRecordFromJSON(credential);
							// The policy's statement blocklist and row cap (authnull_blocklist.h). Set on every login.
							(*myds)->sess->authnull_policy = authnullStatementPolicyFromJSON(credential);
							syslog(LOG_INFO, "[authnull] session %u for %s on %s: %zu blocked commands, %zu blocked patterns, max rows %llu (0 = no cap)",
								thread_session_i, username.c_str(), mfa_db.c_str(), (*myds)->sess->authnull_policy.blocked_commands.size(),
								(*myds)->sess->authnull_policy.blocked_patterns.size(), (*myds)->sess->authnull_policy.max_rows);
							if ((*myds)->sess->authnull_record) {
								syslog(LOG_INFO, "[authnull] session %u for %s on %s is recorded", thread_session_i, username.c_str(), mfa_db.c_str());
							}

							syslog(LOG_INFO, "Mapped MFA data for %s: DB=%s, Privileges=%s",
								username.c_str(), mfa_db.c_str(), json(mfa_privileges).dump().c_str());

							// Only now hand the backend password to the auth comparison below.
							pass2 = backend_pass;
						} catch (const json::parse_error& e) {
							syslog(LOG_ERR, "[ERROR] Failed to parse API response as JSON: %s", e.what());
							throw;
						}
						} // the answer
					} catch (const std::exception& e) {
						syslog(LOG_ERR, "[ERROR] Exception during authentication process: %s", e.what());
						mfa_waiting = false;
						(*myds)->sess->authnull_mfa_username.clear();
					}
					
					if (curl) curl_easy_cleanup(curl);
					if (headers) curl_slist_free_all(headers);
					if (mfa_waiting) {
						ret = EXECUTION_STATE::PENDING_MFA;
						goto __exit_process_pkt_handshake_response;
					}
				}
			}
			if (pass) {
				free(pass);
			}


			pass = strdup(pass2.c_str());  // Replace client's password with yours
			pass_len = pass2.length();

			// pass2 is only ever populated by an explicitly approved MFA response. If MFA
			// was refused, timed out, or returned no usable credential it is still empty,
			// and an empty pass_len must never authenticate - a backend user with an empty
			// stored password would otherwise compare equal and be let straight through.
			if (pass_len == 0) {
				syslog(LOG_WARNING, "[WARNING] No approved MFA credential for user '%s'; denying session", clean_user.c_str());
			} else if (strlen(password) == pass_len && strcmp(password, pass) == 0) {
				syslog(LOG_DEBUG, "Row Data: Processing 2");
				ret = EXECUTION_STATE::SUCCESSFUL;
			}
		}
		break;
		case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256:
		{
			const char* mech;
			uint32_t length;
			const unsigned char* data;
			int read_pos = 0;
			using_password = true;

			if ((*myds)->scram_state == NULL) {
				(*myds)->scram_state = scram_state_init();
			}

			PgCredentials stored_user_info{ '\0' };

			if (!(*myds)->scram_state->server_nonce) {
				int pos = get_string((const char*)hdr.data.ptr, hdr.data.size, &mech);
				if (pos == 0 || strcmp(mech, "SCRAM-SHA-256") != 0) {
					generate_error_packet(true, false, "Invalid or missing SASL mechanism", 
										PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
					break;
				}

				read_pos = pos;
				if (!get_uint32be(((unsigned char*)hdr.data.ptr) + read_pos, &length) || 
					(hdr.data.size - read_pos - 4) < length) {
					generate_error_packet(true, false, "Malformed SASL packet", 
										PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
					break;
				}
				
				read_pos += 4;
				
				// Use the data directly from the packet for SCRAM authentication
				if (!scram_handle_client_first(
						(*myds)->scram_state,
						&stored_user_info,
						((const unsigned char*)hdr.data.ptr) + read_pos,
						length
					)) {
					generate_error_packet(true, false, "SASL authentication failed", 
										PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
					break;
				}
				ret = EXECUTION_STATE::PENDING;
			} else {
				/* process as SASLResponse */
				data = (const unsigned char*)hdr.data.ptr;
				length = hdr.data.size;

				if (scram_handle_client_final((*myds)->scram_state, &stored_user_info, data, length)) {
					/* save SCRAM keys for user */
					if (!(*myds)->scram_state->adhoc) {
						syslog(LOG_DEBUG, "Row Data: Successfully processed SCRAM authentication");
						memcpy(stored_user_info.scram_ClientKey,
							(*myds)->scram_state->ClientKey,
							sizeof((*myds)->scram_state->ClientKey));
						memcpy(stored_user_info.scram_ServerKey,
							(*myds)->scram_state->ServerKey,
							sizeof((*myds)->scram_state->ServerKey));
						stored_user_info.has_scram_keys = true;
					}

					free_scram_state((*myds)->scram_state);
					(*myds)->scram_state = NULL;
					ret = EXECUTION_STATE::SUCCESSFUL;
				}
				else {
					proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SASL authentication failed.\n", 
							(*myds), (*myds)->sess, user);
					generate_error_packet(true, false, "SASL authentication failed", 
										PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
				}
			}
		}
		break;
		default:
			proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s' . goto __exit_process_pkt_handshake_response . Unknown auth method\n", (*myds), (*myds)->sess, user);
			//generate_error_packet(true, false, "authentication method not supported", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
			break;
		}
	} else {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. User not found in the database.\n", (*myds), (*myds)->sess, user);
		generate_error_packet(true, false, "User not found", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
	}
	// set the default session charset
	//(*myds)->sess->default_charset = charset;
	
	/*if (pass_len == 0 && strlen(password) == 0) {
		ret = true;
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , username='%s' , password=''\n", (*myds), (*myds)->sess, user);
	}*/

	assert(sess);
	assert(sess->client_myds);
	//assert(sess->client_myds->myconn);
	/*myconn->set_charset(charset, CONNECT_START);
	{
		std::stringstream ss;
		ss << charset;

		mysql_variables.client_set_value(sess, SQL_CHARACTER_SET_RESULTS, ss.str().c_str());
		mysql_variables.client_set_value(sess, SQL_CHARACTER_SET_CLIENT, ss.str().c_str());
		mysql_variables.client_set_value(sess, SQL_CHARACTER_SET_CONNECTION, ss.str().c_str());
		mysql_variables.client_set_value(sess, SQL_COLLATION_CONNECTION, ss.str().c_str());
	}
*/


	if (ret == EXECUTION_STATE::SUCCESSFUL) {

		(*myds)->DSS = STATE_CLIENT_HANDSHAKE;

		if (userinfo->username) free(userinfo->username);
		if (userinfo->password) free(userinfo->password);

		if (!backend_user.empty() && backend_password != NULL) {
			// The backend connection is made as the restricted role (see the MFA block).
			userinfo->username = strdup(backend_user.c_str());
			userinfo->password = strdup(backend_password);
		} else {
			userinfo->username = strdup((const char*)user);
			userinfo->password = strdup((const char*)password);
		}

		const char* db = (*myds)->myconn->conn_params.get_value(PG_DATABASE);
		userinfo->set_dbname(db ? db : userinfo->username);

		const char* charset = (*myds)->myconn->conn_params.get_value(PG_CLIENT_ENCODING);

		//if (charset)
		//	(*myds)->sess->default_charset = charset;
	}
	else {
		// we always duplicate username and password, or crashes happen
		if (!userinfo->username) // if set already, ignore
			userinfo->username = strdup((const char*)user);
		if (using_password)
			userinfo->password = strdup((const char*)"");
	}
	userinfo->set(NULL, NULL, NULL, NULL); // just to call compute_hash()

__exit_process_pkt_handshake_response:
	free(pass);
	if (backend_password) {
		free(backend_password);
		backend_password = NULL;
	}
	if (password) {
		free(password);
		password = NULL;
	}
	if (sha1_pass) {
		free(sha1_pass);
		sha1_pass = NULL;
	}

	if (ret == EXECUTION_STATE::SUCCESSFUL) {
		//ret = verify_user_attributes(__LINE__, __func__, user);
	}
	return ret;
}

void PgSQL_Protocol::welcome_client() {
	PG_pkt pgpkt(128);

	pgpkt.set_multi_pkt_mode(true);
	pgpkt.write_AuthenticationOk();
	
	if (sess->session_type == PROXYSQL_SESSION_ADMIN)
		pgpkt.write_ParameterStatus("is_superuser", "on"); // only for admin

	const char* application_name = (*myds)->myconn->conn_params.get_value(PG_APPLICATION_NAME);
	if (application_name)
		pgpkt.write_ParameterStatus("application_name", application_name);

	const char* client_encoding = (*myds)->myconn->conn_params.get_value(PG_CLIENT_ENCODING);
	if (client_encoding)
		pgpkt.write_ParameterStatus("client_encoding", client_encoding);
	// if client does not provide client_encoding, PostgreSQL uses the default client encoding. 
	// We need to save the default client encoding to send it to the client in case client doesn't provide one.
	else if (pgsql_thread___default_client_encoding) 
		pgpkt.write_ParameterStatus("client_encoding", pgsql_thread___default_client_encoding);

	if (pgsql_thread___server_version)
		pgpkt.write_ParameterStatus("server_version", pgsql_thread___server_version);

	pgpkt.write_ParameterStatus("server_encoding", "UTF8");

	pgpkt.write_ReadyForQuery();
	pgpkt.set_multi_pkt_mode(false);

	auto buff = pgpkt.detach();
	(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	//(*myds)->DSS = STATE_CLIENT_AUTH_OK;
	//(*myds)->sess->status = WAITING_CLIENT_DATA;
}

void PgSQL_Protocol::generate_error_packet(bool send, bool ready, const char* msg, PGSQL_ERROR_CODES code, bool fatal, bool track, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);

	if (send) {
		// in case of fatal error we dont generate ready packets
		ready = !fatal;
	}

	PG_pkt pgpkt{};

	if (ready)
		pgpkt.set_multi_pkt_mode(true);

	pgpkt.write_generic('E', "cscscscsc", 
		'S', fatal ? "FATAL" : "ERROR",
		'V', fatal ? "FATAL" : "ERROR",
		'C', PgSQL_Error_Helper::get_error_code(code), 'M', msg, 0);

	if (ready == true) {
		pgpkt.write_ReadyForQuery();
		pgpkt.set_multi_pkt_mode(false);
	}

	
	auto buff = pgpkt.detach();
	if (send) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
		switch ((*myds)->DSS) {
		case STATE_SERVER_HANDSHAKE:
		case STATE_CLIENT_HANDSHAKE:
		case STATE_QUERY_SENT_DS:
		case STATE_QUERY_SENT_NET:
		case STATE_ERR:
			(*myds)->DSS = STATE_ERR;
			break;
		case STATE_OK:
			break;
		case STATE_SLEEP:
			if ((*myds)->sess->session_fast_forward == true) { // see issue #733
				break;
			}
		default:
			// LCOV_EXCL_START
			assert(0);
			// LCOV_EXCL_STOP
		}
	}

	if (_ptr) {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}

	if (track) {
		if (*myds && (*myds)->sess && (*myds)->sess->thread) {
			(*myds)->sess->thread->status_variables.stvar[st_var_generated_pkt_err]++;
		}
	}
}

bool PgSQL_Protocol::scram_handle_client_first(ScramState* scram_state, PgCredentials* user, const unsigned char* data, uint32_t datalen)
{
	char* ibuf;
	char* input;

	scram_reset_error();

	ibuf = (char*)malloc(datalen + 1);
	if (ibuf == NULL)
		return false;
	memcpy(ibuf, data, datalen);
	ibuf[datalen] = '\0';

	input = ibuf;
	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM client-first-message = \"%s\"\n", (*myds), (*myds)->sess, user->name, input);
	if (!read_client_first_message(input,
		&scram_state->cbind_flag,
		&scram_state->client_first_message_bare,
		&scram_state->client_nonce))
		goto failed;

	if (!user->mock_auth) {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. stored secret = \"%s\"\n", (*myds), (*myds)->sess, user->name, user->passwd);
		switch (get_password_type(user->passwd)) {
		case PASSWORD_TYPE_MD5:
			proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM authentication failed: user has MD5 secret\n", (*myds), (*myds)->sess, user->name);
			goto failed;
		case PASSWORD_TYPE_PLAINTEXT:
		case PASSWORD_TYPE_SCRAM_SHA_256:
			break;
		}
	}

	if (!build_server_first_message(scram_state, user->name, user->mock_auth ? NULL : user->passwd))
		goto failed;

	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM server-first-message = \"%s\"\n", (*myds), (*myds)->sess, user->name, scram_state->server_first_message);
	{
		PG_pkt pgpkt{};
		pgpkt.write_AuthenticationRequest(PG_PKT_AUTH_SASL_CONT, (const uint8_t*)scram_state->server_first_message, strlen(scram_state->server_first_message));
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	}

	free(ibuf);
	return true;
failed:
	free(ibuf);
	return false;
}

bool PgSQL_Protocol::scram_handle_client_final(ScramState* scram_state, PgCredentials* user, const unsigned char* data, uint32_t datalen)
{
	char* ibuf;
	char* input;
	const char* client_final_nonce = NULL;
	char* proof = NULL;
	char* server_final_message;

	scram_reset_error();

	ibuf = (char*)malloc(datalen + 1);
	if (ibuf == NULL)
		return false;
	memcpy(ibuf, data, datalen);
	ibuf[datalen] = '\0';

	input = ibuf;
	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM client-final-message = \"%s\"\n", (*myds), (*myds)->sess, user->name, input);
	if (!read_client_final_message(scram_state, data, input,
		&client_final_nonce,
		&proof))
		goto failed;

	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM client-final-message-without-proof = \"%s\"\n", (*myds), 
		(*myds)->sess, user->name, scram_state->client_final_message_without_proof);

	if (!verify_final_nonce(scram_state, client_final_nonce)) {
		proxy_error("Invalid SCRAM response (nonce does not match)\n");
		goto failed;
	}

	if (!verify_client_proof(scram_state, proof)) {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s. Password authentication failed\n", (*myds),
			(*myds)->sess, user->name);
		goto failed;
	}

	server_final_message = build_server_final_message(scram_state);
	if (!server_final_message)
		goto failed;
	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s. SCRAM server-final-message = \"%s\"\n", (*myds),
		(*myds)->sess, user->name, server_final_message);

	{
		PG_pkt pgpkt{};
		pgpkt.write_AuthenticationRequest(PG_PKT_AUTH_SASL_FIN, (const uint8_t*)server_final_message, strlen(server_final_message));
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	}

	free(server_final_message);
	free(proof);
	free(ibuf);
	return true;
failed:
	free(proof);
	free(ibuf);
	return false;
}

char* extract_tag_from_query(const char* query) {

	constexpr size_t crete_table_len = sizeof("CREATE TABLE AS") - 1;

	size_t qtlen = strlen(query);
	if ((qtlen > crete_table_len) && strncasecmp(query, "CREATE TABLE AS", crete_table_len) == 0) {
		return strdup("SELECT");
	}
	else {
		const char* fs = strchr(query, ' ');

		if (fs != NULL) {
			qtlen = (fs - query) + 1;
		}
		char buf[qtlen];
		memcpy(buf, query, qtlen - 1);
		buf[qtlen - 1] = 0;
		{
			char* s = buf;
			while (*s) {
				*s = toupper((unsigned char)*s);
				s++;
			}
		}

		return strdup(buf);
	}
}


bool PgSQL_Protocol::generate_ok_packet(bool send, bool ready, const char* msg, int rows, const char* query, char trx_state, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);

	PG_pkt pgpkt{};

	if (ready == true) {
		pgpkt.set_multi_pkt_mode(true);
	}

	char* tag = extract_tag_from_query(query);
	assert(tag);

	char tmpbuf[128];
	if (strcmp(tag, "INSERT") == 0) {
		sprintf(tmpbuf, "%s 0 %d", tag, rows);
		pgpkt.write_CommandComplete(tmpbuf);
	} else if (strcmp(tag, "UPDATE") == 0 ||
		strcmp(tag, "DELETE") == 0 ||
		strcmp(tag, "MERGE") == 0 ||
		strcmp(tag, "MOVE") == 0 ||
		strcmp(tag, "FETCH") == 0 ||
		strcmp(tag, "COPY") == 0 ||
		strcmp(tag, "SELECT") == 0 ||
		strcmp(tag, "COPY") == 0 ) {
		sprintf(tmpbuf, "%s %d", tag, rows);
		pgpkt.write_CommandComplete(tmpbuf);
	} else {
		pgpkt.write_CommandComplete(tag);
	}
	
	if (ready == true) {
		pgpkt.write_ReadyForQuery(trx_state);
		pgpkt.set_multi_pkt_mode(false);
	}

	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	} else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	free(tag);
	return true;
}

//bool PgSQL_Protocol::generate_row_description(bool send, PgSQL_Query_Result* rs, const PG_Fields& fields, unsigned int size) {
//	if ((*myds)->sess->mirror == true) {
//		return true;
//	}
//
//	unsigned char* _ptr = NULL;
//
//	if (rs) {
//		if (size <= (PGSQL_RESULTSET_BUFLEN - rs->buffer_used)) {
//			// there is space in the buffer, add the data to it
//			_ptr = rs->buffer + rs->buffer_used;
//			rs->buffer_used += size;
//		} else {
//			// there is no space in the buffer, we flush the buffer and recreate it
//			rs->buffer_to_PSarrayOut();
//			// now we can check again if there is space in the buffer
//			if (size <= (PGSQL_RESULTSET_BUFLEN - rs->buffer_used)) {
//				// there is space in the NEW buffer, add the data to it
//				_ptr = rs->buffer + rs->buffer_used;
//				rs->buffer_used += size;
//			} else {
//				// a new buffer is not enough to store the new row
//				_ptr = (unsigned char*)l_alloc(size);
//			}
//		}
//	} else {
//		_ptr = (unsigned char*)l_alloc(size);
//	}
//
//	PG_pkt pgpkt(_ptr, 0);
//
//	pgpkt.put_char('T');
//	pgpkt.put_uint32(size );
//	pgpkt.put_uint16(fields.size());
//
//	for (unsigned int i = 0; i < fields.size(); i++) {
//		pgpkt.put_string(fields[i].name);
//		pgpkt.put_uint32(fields[i].tbl_oid);
//		pgpkt.put_uint16(fields[i].col_idx);
//		pgpkt.put_uint32(fields[i].type_oid);
//		pgpkt.put_uint16(fields[i].col_len);
//		pgpkt.put_uint32(fields[i].type_mod);
//		pgpkt.put_uint16(fields[i].fmt);
//	}
//
//	if (send == true) { (*myds)->PSarrayOUT->add((void*)_ptr, size); }
//	
////#ifdef DEBUG
////	if (dump_pkt) { __dump_pkt(__func__, _ptr, size); }
////#endif
//	if (rs) {
//		if (_ptr >= rs->buffer && _ptr < rs->buffer + PGSQL_RESULTSET_BUFLEN) {
//			// we are writing within the buffer, do not add to PSarrayOUT
//		} else {
//			// we are writing outside the buffer, add to PSarrayOUT
//			rs->PSarrayOUT.add(_ptr, size);
//		}
//	}
//	return true;
//}
unsigned int PgSQL_Protocol::copy_row_description_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	syslog(LOG_INFO, "turning : 10");
	assert(pg_query_result);
	assert(result);
	
	unsigned int fields_cnt = PQnfields(result);
	unsigned int size = 1 + 4 + 2;
	for (unsigned int i = 0; i < fields_cnt; i++) {
		size += strlen(PQfname(result, i)) + 1 + 18; // null terminator, name, reloid, colnr, oid, typsize, typmod, fmt
	}

	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row description. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('T');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_uint16(fields_cnt);

	for (unsigned int i = 0; i < fields_cnt; i++) {
		pgpkt.put_string(PQfname(result, i));
		pgpkt.put_uint32(PQftable(result, i));
		pgpkt.put_uint16(PQftablecol(result, i));
		pgpkt.put_uint32(PQftype(result, i));
		pgpkt.put_uint16(PQfsize(result, i));
		pgpkt.put_uint32(PQfmod(result, i));
		pgpkt.put_uint16(PQfformat(result, i));
	}

	if (send == true) { 
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

//#ifdef DEBUG
//	if (dump_pkt) { __dump_pkt(__func__, _ptr, size); }
//#endif

	pg_query_result->resultset_size = size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	
	pg_query_result->num_fields = fields_cnt;
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_row_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
    assert(pg_query_result);
    assert(result);
    assert(pg_query_result->num_fields);
    
    const unsigned int numRows = PQntuples(result);
    const unsigned int numFields = pg_query_result->num_fields;
    unsigned int total_size = 0;
    
    // Result data never goes to the log (test/authnull/authnull_no_data_in_logs_test.cpp).
    for (unsigned int i = 0; i < numRows; i++) {
        // --- Build data packet ---
        unsigned int size = 1 + 4 + 2;
        for (unsigned int j = 0; j < numFields; j++) {
            size += PQgetlength(result, i, j) + 4;
        }
        total_size += size;
        
        bool alloced_new_buffer = false;
        unsigned char* _ptr = pg_query_result->buffer_reserve_space(size); // Fixed pointer syntax
        if (_ptr == NULL) {
            _ptr = (unsigned char*)malloc(size); // Fixed allocation call
            alloced_new_buffer = true;
        }
        
        PG_pkt pgpkt(_ptr, size);
        pgpkt.put_char('D');
        pgpkt.put_uint32(size - 1);
        pgpkt.put_uint16(numFields);
        
        for (unsigned int j = 0; j < numFields; j++) {
            int column_value_len = PQgetlength(result, i, j);
            if (column_value_len == 0 && PQgetisnull(result, i, j)) {
                column_value_len = -1;
            }
            pgpkt.put_uint32(column_value_len);
            if (column_value_len > 0) {
                if (j < pg_query_result->authnull_mask.size() && pg_query_result->authnull_mask[j]) {
                    // Field masking: same length, '*' (zeros for a binary value).
                    const bool bin = j < pg_query_result->authnull_mask_binary.size() && pg_query_result->authnull_mask_binary[j];
                    const std::string masked = authnullMaskedValue(NULL, column_value_len, bin);
                    pgpkt.put_bytes(masked.data(), column_value_len);
                } else {
                    pgpkt.put_bytes(PQgetvalue(result, i, j), column_value_len);
                }
            }
        }
        
        if (alloced_new_buffer) {
            pg_query_result->PSarrayOUT.add(_ptr, size);
        }
        
        pg_query_result->resultset_size += size;
        pg_query_result->pkt_count++;
    }
    
    pg_query_result->num_rows += numRows;
    syslog(LOG_INFO, "Successfully processed all rows. Final row count: %u", pg_query_result->num_rows);
    
    return total_size;
}

unsigned int PgSQL_Protocol::copy_command_completion_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result, 
	bool extract_affected_rows) {
	syslog(LOG_INFO, "turning : 9");
	assert(pg_query_result);
	assert(result);

	const char* tag = PQcmdStatus((PGresult*)result);
	if (!tag) assert(0); // for testing it should not be null

	const unsigned int size = strlen(tag) + 1 + 1 + 4; // tag length, null byte, 'C', length, tag
	bool alloced_new_buffer = false;
	
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);
	
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('C');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_string(tag);

	if (send == true) { 
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;

    // To prevent rows sent from being considered as affected rows,
    // we avoid extracting affected rows for SELECT queries.
	if (extract_affected_rows) {
		const char* extracted_affect_rows = PQcmdTuples(const_cast<PGresult*>(result));
		if (*extracted_affect_rows)
			pg_query_result->affected_rows = strtoull(extracted_affect_rows, NULL, 10);
	}
	return size;
}

unsigned int PgSQL_Protocol::copy_error_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	syslog(LOG_INFO, "turning : 8");
	assert(pg_query_result);
	assert(result);

	const char* severity = PQresultErrorField(result, PG_DIAG_SEVERITY);
	const char* text = PQresultErrorField(result, PG_DIAG_SEVERITY_NONLOCALIZED);
	const char* sqlstate = PQresultErrorField(result, PG_DIAG_SQLSTATE);
	const char* primary = PQresultErrorField(result, PG_DIAG_MESSAGE_PRIMARY);
	const char* detail = PQresultErrorField(result, PG_DIAG_MESSAGE_DETAIL);
	const char* hint = PQresultErrorField(result, PG_DIAG_MESSAGE_HINT);
	const char* position = PQresultErrorField(result, PG_DIAG_STATEMENT_POSITION);
	const char* internal_position = PQresultErrorField(result, PG_DIAG_INTERNAL_POSITION);
	const char* internal_query = PQresultErrorField(result, PG_DIAG_INTERNAL_QUERY);
	const char* context = PQresultErrorField(result, PG_DIAG_CONTEXT);
	const char* schema_name = PQresultErrorField(result, PG_DIAG_SCHEMA_NAME);
	const char* table_name = PQresultErrorField(result, PG_DIAG_TABLE_NAME);
	const char* column_name = PQresultErrorField(result, PG_DIAG_COLUMN_NAME);
	const char* datatype_name = PQresultErrorField(result, PG_DIAG_DATATYPE_NAME);
	const char* constraint_name = PQresultErrorField(result, PG_DIAG_CONSTRAINT_NAME);
	const char* source_file = PQresultErrorField(result, PG_DIAG_SOURCE_FILE);
	const char* source_line = PQresultErrorField(result, PG_DIAG_SOURCE_LINE);
	const char* source_function = PQresultErrorField(result, PG_DIAG_SOURCE_FUNCTION);

	unsigned int size = 1 + 4 + 1; // 'E', length, null byte

	if (severity) size += strlen(severity) + 1 + 1;
	if (text) size += strlen(text) + 1 + 1;
	if (sqlstate) size += strlen(sqlstate) + 1 + 1;
	if (primary) size += strlen(primary) + 1 + 1;
	if (detail) size += strlen(detail) + 1 + 1;
	if (hint) size += strlen(hint) + 1 + 1;
	if (position) size += strlen(position) + 1 + 1;
	if (internal_position) size += strlen(internal_position) + 1 + 1;
	if (internal_query) size += strlen(internal_query) + 1 + 1;
	if (context) size += strlen(context) + 1 + 1;
	if (schema_name) size += strlen(schema_name) + 1 + 1;
	if (table_name) size += strlen(table_name) + 1 + 1;
	if (column_name) size += strlen(column_name) + 1 + 1;
	if (datatype_name) size += strlen(datatype_name) + 1 + 1;
	if (constraint_name) size += strlen(constraint_name) + 1 + 1;
	if (source_file) size += strlen(source_file) + 1 + 1;
	if (source_line) size += strlen(source_line) + 1 + 1;
	if (source_function) size += strlen(source_function) + 1 + 1;

	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);
	
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('E');
	pgpkt.put_uint32(size - 1); 
	if (severity) {
		pgpkt.put_char('S');
		pgpkt.put_string(severity);
	}
	if (text) {
		pgpkt.put_char('V');
		pgpkt.put_string(text);
	}
	if (sqlstate) {
		pgpkt.put_char('C');
		pgpkt.put_string(sqlstate);
	}
	if (primary) {
		pgpkt.put_char('M');
		pgpkt.put_string(primary);
	}
	if (detail) {
		pgpkt.put_char('D');
		pgpkt.put_string(detail);
	}
	if (hint) {
		pgpkt.put_char('H');
		pgpkt.put_string(hint);
	}
	if (position) {
		pgpkt.put_char('P');
		pgpkt.put_string(position);
	}
	if (internal_position) {
		pgpkt.put_char('p');
		pgpkt.put_string(internal_position);
	}
	if (internal_query) {
		pgpkt.put_char('q');
		pgpkt.put_string(internal_query);
	}
	if (context) {
		pgpkt.put_char('W');
		pgpkt.put_string(context);
	}
	if (schema_name) {
		pgpkt.put_char('s');
		pgpkt.put_string(schema_name);
	}
	if (table_name) {
		pgpkt.put_char('t');
		pgpkt.put_string(table_name);
	}
	if (column_name) {
		pgpkt.put_char('c');
		pgpkt.put_string(column_name);
	}
	if (datatype_name) {
		pgpkt.put_char('d');
		pgpkt.put_string(datatype_name);
	}
	if (constraint_name) {
		pgpkt.put_char('n');
		pgpkt.put_string(constraint_name);
	}
	if (source_file) {
		pgpkt.put_char('F');
		pgpkt.put_string(source_file);
	}
	if (source_line) {
		pgpkt.put_char('L');
		pgpkt.put_string(source_line);
	}
	if (source_function) {
		pgpkt.put_char('R');
		pgpkt.put_string(source_function);
	}
	pgpkt.put_char('\0');

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}
	
	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_empty_query_response_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	syslog(LOG_INFO, "turning : 7");
	assert(pg_query_result);
	// we are currently not using result. It is just for future use

	const unsigned int size = 1 + 4; // I, length
	bool alloced_new_buffer = false;

	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('I');
	pgpkt.put_uint32(size - 1);

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_ready_status_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, PGTransactionStatusType txn_status) {
	
	syslog(LOG_INFO, "turning : 6");assert(pg_query_result);

	char txn_state = 'I';
	if (txn_status == PQTRANS_INTRANS)
		txn_state = 'T';
	else if (txn_status == PQTRANS_INERROR)
		txn_state = 'E';

	const unsigned int size = 1 + 4 + 1; // Z, length, I/T/E
	bool alloced_new_buffer = false;

	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('Z');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_char(txn_state);

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_buffer_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PSresult* result) {
	syslog(LOG_INFO, "turning : 5");
	assert(pg_query_result);
	assert(result && result->len && result->data);

	bool alloced_new_buffer = false;

	const unsigned int size = result->len;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	memcpy(_ptr, result->data, size);
	// Field masking, in place: the row keeps its length (authnull_masking.h).
	if (!pg_query_result->authnull_mask.empty()) {
		authnullMaskDataRow(_ptr, size, pg_query_result->authnull_mask, pg_query_result->authnull_mask_binary);
	}

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;

	// assuming single-row result
	if (result->id == 'D')
		pg_query_result->num_rows += 1;

	return size;
}

PgSQL_Query_Result::PgSQL_Query_Result() {
	syslog(LOG_INFO, "turning : 4");
	buffer = NULL;
	transfer_started = false;
	buffer_used = 0;
	resultset_size = 0;
	num_fields = 0;
	num_rows = 0;
	pkt_count = 0;
	affected_rows = -1;
	result_packet_type = PGSQL_QUERY_RESULT_NO_DATA;
}

PgSQL_Query_Result::~PgSQL_Query_Result() {
	syslog(LOG_DEBUG, "[DEBUG] 22222222222");
	PtrSize_t pkt;
	while (PSarrayOUT.len) {
		PSarrayOUT.remove_index_fast(0, &pkt);
		l_free(pkt.size, pkt.ptr);
	}

	if (buffer) {
		free(buffer);
		buffer = NULL;
	}
}

void PgSQL_Query_Result::buffer_init() {
	if (buffer == NULL) {
		buffer = (unsigned char*)malloc(PGSQL_RESULTSET_BUFLEN);
	}
	buffer_used = 0;
	syslog(LOG_INFO, "turning : 2");
}

void PgSQL_Query_Result::init(PgSQL_Protocol* _proto, PgSQL_Data_Stream* _myds, PgSQL_Connection* _conn) {
	PROXY_TRACE2();
	transfer_started = false;
	proto = _proto;
	conn = _conn;
	myds = _myds;
	buffer_init();
	reset();
	syslog(LOG_INFO, "turning : 1");
	if (proto == NULL) {
		return; // this is a mirror
	}
}

unsigned int PgSQL_Query_Result::add_row_description(const PGresult* result) {
	syslog(LOG_INFO, "EPFFFFFFFFFFF : 3");
	const unsigned int res = proto->copy_row_description_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_TUPLE;
	authnull_rows = 0; // a new result set: the row cap counts afresh
	authnull_capped_at = 0;

	// Which columns of this result set the session's field masking covers (authnull_masking.h).
	authnull_mask.clear();
	authnull_mask_binary.clear();
	PgSQL_Session* sess = myds ? myds->sess : NULL;
	if (sess && result && !sess->authnull_mask_policy.empty()) {
		const int n = PQnfields(result);
		std::vector<AuthnullResultColumn> cols;
		cols.reserve(n > 0 ? n : 0);
		for (int i = 0; i < n; i++) {
			const char* name = PQfname(result, i);
			cols.push_back({name ? name : "", PQftable(result, i) != InvalidOid, PQfformat(result, i) == 1});
			authnull_mask_binary.push_back(PQfformat(result, i) == 1);
		}
		authnull_mask = authnullMaskColumns(sess->authnull_mask_policy, cols, sess->authnull_mask_query);
	}
	if (authnull_pgx::Extended* ext = authnull_ext()) {
		authnull_put(ext->onRowDescription(authnull_take_last(res)));
	}
	return res;
}

authnull_pgx::Extended* PgSQL_Query_Result::authnull_ext() {
	PgSQL_Session* sess = (proto && myds) ? myds->sess : NULL;
	return (sess && sess->authnull_ext.running()) ? &sess->authnull_ext : NULL;
}

// authnull_take_last takes back the message of size bytes just written: the end of the buffer, or,
// when it did not fit there, the last packet.
std::string PgSQL_Query_Result::authnull_take_last(unsigned int size) {
	std::string m;
	if (buffer_used >= size) {
		m.assign((const char*)buffer + buffer_used - size, size);
		buffer_used -= size;
	} else if (PSarrayOUT.len) {
		PtrSize_t pkt;
		PSarrayOUT.remove_index(PSarrayOUT.len - 1, &pkt);
		m.assign((const char*)pkt.ptr, pkt.size);
		l_free(pkt.size, pkt.ptr);
	}
	resultset_size -= (m.size() <= resultset_size ? m.size() : resultset_size);
	return m;
}

void PgSQL_Query_Result::authnull_put(const std::string& bytes) {
	if (bytes.empty()) return;
	unsigned char* p = buffer_reserve_space(bytes.size());
	if (p == NULL) {
		p = (unsigned char*)l_alloc(bytes.size());
		PSarrayOUT.add(p, bytes.size());
	}
	memcpy(p, bytes.data(), bytes.size());
	resultset_size += bytes.size();
}

// authnull_cap_reached: whether the current result set already holds the session policy's maxRows
// rows; the row about to be added is then dropped (authnull_blocklist.h). The connection still
// reads every row from the backend, so it stays in step; CommandComplete then says what was sent.
bool PgSQL_Query_Result::authnull_cap_reached() {
	PgSQL_Session* sess = (proto && myds) ? myds->sess : NULL;
	const unsigned long long cap = sess ? sess->authnull_policy.max_rows : 0;
	if (cap == 0 || authnull_rows < cap) return false;
	authnull_capped_at = cap;
	sess->authnull_capped = true;
	return true;
}

unsigned int PgSQL_Query_Result::add_row(const PGresult* result) {
	syslog(LOG_INFO, "EPFFFFFFFFFFF : 1");
	// Single-row mode (PgSQL_Connection::set_single_row_mode): one row per call.
	if (authnull_cap_reached()) return 0;
	authnull_rows += PQntuples(result);
	return proto->copy_row_to_PgSQL_Query_Result(false,this, result);
}

unsigned int PgSQL_Query_Result::add_row(const PSresult* result) {
	syslog(LOG_INFO, "EPFFFFFFFFFFF : 2");
	if (result->id == 'D') {
		if (authnull_cap_reached()) return 0;
		authnull_rows++;
	}

	const unsigned int res = proto->copy_buffer_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_TUPLE; // temporary
	return res;
}

unsigned int PgSQL_Query_Result::add_error(const PGresult* result) {
	unsigned int size = 0;

	authnull_pgx::Extended* ext = authnull_ext();
	if (result) {
		size = proto->copy_error_to_PgSQL_Query_Result(false, this, result);
		if (ext) {
			authnull_put(ext->onError(authnull_take_last(size)));
		}
		PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
	}
	else {
		PtrSize_t pkt;
		if (myds && myds->killed_at) { // see case #750
			if (myds->kill_type == 0) {
				proto->generate_error_packet(false, false, (char*)"Query execution was interrupted, query_timeout exceeded",
					PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED, false, false, &pkt);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
			} else {
				proto->generate_error_packet(false, false, (char*)"Query execution was interrupted",
					PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED, false, false, &pkt);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1317);
			}
		} else if (conn->is_error_present()) {
			proto->generate_error_packet(false, false, conn->get_error_message().c_str(), conn->get_error_code(), false, false, &pkt);
			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
		} else {
			assert(0); // should never reach here
		}

		if (ext) {
			authnull_put(ext->onError(std::string((const char*)pkt.ptr, pkt.size)));
			l_free(pkt.size, pkt.ptr);
		} else {
			PSarrayOUT.add(pkt.ptr, pkt.size);
			resultset_size += pkt.size;
		}
		size = pkt.size;
	}

	result_packet_type |= PGSQL_QUERY_RESULT_ERROR;
	return size;
}

unsigned int PgSQL_Query_Result::add_empty_query_response(const PGresult* result) {
	const unsigned int bytes = proto->copy_empty_query_response_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_EMPTY;
	if (authnull_pgx::Extended* ext = authnull_ext()) {
		authnull_put(ext->onComplete(authnull_take_last(bytes)));
	}
	return bytes;
}

unsigned int PgSQL_Query_Result::add_ready_status(PGTransactionStatusType txn_status) {
	const unsigned int bytes = proto->copy_ready_status_to_PgSQL_Query_Result(false, this, txn_status);
	if (authnull_pgx::Extended* ext = authnull_ext()) {
		authnull_put(ext->onReady(authnull_take_last(bytes)));
	}
	buffer_to_PSarrayOut();
	result_packet_type |= PGSQL_QUERY_RESULT_READY;
	return bytes;
}

bool PgSQL_Query_Result::get_resultset(PtrSizeArray* PSarrayFinal) {
    transfer_started = true;

    // Ready packet confirms that the result is complete
    const bool result_complete = (result_packet_type & PGSQL_QUERY_RESULT_READY);

    if (result_complete == true) {
        assert(buffer_used == 0); // we still have data in the buffer
    } else {
        buffer_to_PSarrayOut();
    }

    if (proto) {
        PSarrayFinal->copy_add(&PSarrayOUT, 0, PSarrayOUT.len);
        while (PSarrayOUT.len)
            PSarrayOUT.remove_index(PSarrayOUT.len - 1, NULL);
    }

    if (result_complete)
        reset(); // reset only if result is complete

    return result_complete;
}


void PgSQL_Query_Result::buffer_to_PSarrayOut() {
    syslog(LOG_INFO, "PgSQL_Query_Result::buffer_to_PSarrayOut: PSarrayOUT.len before = %u, buffer_used = %u", PSarrayOUT.len, buffer_used);
    if (buffer_used > 0) {
        unsigned char* buffer_copy = (unsigned char*)malloc(buffer_used);
        if (buffer_copy) {
            memcpy(buffer_copy, buffer, buffer_used);
            PSarrayOUT.add(buffer_copy, buffer_used);
            syslog(LOG_INFO, "PgSQL_Query_Result::buffer_to_PSarrayOut: Added %u bytes to PSarrayOUT", buffer_used);
        } else {
            syslog(LOG_ERR, "PgSQL_Query_Result::buffer_to_PSarrayOut: Failed to allocate buffer for PSarrayOUT");
        }
        buffer_used = 0;
        if (buffer) {
            free(buffer);
            buffer = (unsigned char*)malloc(PGSQL_RESULTSET_BUFLEN);
            syslog(LOG_DEBUG, "PgSQL_Query_Result::buffer_to_PSarrayOut: Reallocated internal buffer");
        } else {
            buffer = (unsigned char*)malloc(PGSQL_RESULTSET_BUFLEN);
            syslog(LOG_DEBUG, "PgSQL_Query_Result::buffer_to_PSarrayOut: Allocated internal buffer");
        }
    }
    syslog(LOG_INFO, "PgSQL_Query_Result::buffer_to_PSarrayOut: PSarrayOUT.len after = %u", PSarrayOUT.len);
}

unsigned long long PgSQL_Query_Result::current_size() {
	unsigned long long intsize = 0;
	intsize += sizeof(PgSQL_Query_Result);
	intsize += PGSQL_RESULTSET_BUFLEN; // size of buffer
	if (PSarrayOUT.len == 0)	// see bug #699
		return intsize;
	intsize += sizeof(PtrSizeArray);
	intsize += (PSarrayOUT.size * sizeof(PtrSize_t*));
	unsigned int i;
	for (i = 0; i < PSarrayOUT.len; i++) {
		PtrSize_t* pkt = PSarrayOUT.index(i);
		if (pkt->size > PGSQL_RESULTSET_BUFLEN) {
			intsize += pkt->size;
		}
		else {
			intsize += PGSQL_RESULTSET_BUFLEN;
		}
	}
	return intsize;
}

unsigned int PgSQL_Query_Result::add_command_completion(const PGresult* result, bool extract_affected_rows) {
	if (authnull_capped_at) {
		// The row cap cut this result set (authnull_blocklist.h): a notice saying so, then the
		// CommandComplete with the rows sent ("SELECT 3", not the server's "SELECT 10").
		std::string notice;
		notice += 'S'; notice += "NOTICE"; notice += '\0';
		notice += 'V'; notice += "NOTICE"; notice += '\0';
		notice += 'C'; notice += "01000"; notice += '\0';
		notice += 'M'; notice += authnullCappedNotice(authnull_capped_at); notice += '\0';
		notice += '\0';
		const char* tag = PQcmdStatus((PGresult*)result);
		std::string out = authnull_pgx::message('N', notice);
		const std::string complete = authnull_pgx::message('C', authnullCappedTag(tag ? tag : "", authnull_rows) + '\0');
		authnull_pgx::Extended* ext = authnull_ext();
		out += ext ? ext->onComplete(complete) : complete;
		authnull_put(out);
		pkt_count += 2;
		authnull_capped_at = 0;
		result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
		return (unsigned int)out.size();
	}
	const unsigned int bytes = proto->copy_command_completion_to_PgSQL_Query_Result(false, this, result, extract_affected_rows);
	result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
	if (authnull_pgx::Extended* ext = authnull_ext()) {
		authnull_put(ext->onComplete(authnull_take_last(bytes)));
	}
	/*if (affected_rows) {
		myds->sess->CurrentQuery.have_affected_rows = true; // if affected rows is set, last_insert_id is set too
		myds->sess->CurrentQuery.affected_rows = affected_rows;
		myds->sess->CurrentQuery.last_insert_id = 0; // not supported
	}*/
	return bytes;
}

unsigned char* PgSQL_Query_Result::buffer_reserve_space(unsigned int size) {
	unsigned char* ret_buffer = NULL;
	if (size <= buffer_available_capacity()) {
		// there is space in the buffer, add the data to it
		ret_buffer = buffer + buffer_used;
		buffer_used += size;
	}
	else {
		// there is no space in the buffer, we flush the buffer and recreate it
		buffer_to_PSarrayOut();
		// now we can check again if there is space in the buffer
		if (size <= buffer_available_capacity()) {
			// there is space in the NEW buffer, add the data to it
			ret_buffer = buffer + buffer_used;
			buffer_used += size;
		}
	}
	return ret_buffer;
}

void PgSQL_Query_Result::reset() {
	authnull_mask.clear();
	authnull_mask_binary.clear();
	authnull_rows = 0;
	authnull_capped_at = 0;
	resultset_size = 0;
	num_fields = 0;
	num_rows = 0;
	pkt_count = 0;
	affected_rows = -1;
	result_packet_type = PGSQL_QUERY_RESULT_NO_DATA;
}
