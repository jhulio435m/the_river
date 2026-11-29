#include "server/user_repository.h"

#include <cstdlib>
#include <ctime>
#include <iostream>

#include <openssl/rand.h>

#include "common/scram.h"
#include "common/secure_envelope.h"
#include "common/security_utils.h"
#include "common/shared_config.h"

namespace {

// RAII wrapper so every early return finalizes the statement.
class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &st_, nullptr) != SQLITE_OK) {
            sqlite3_finalize(st_);
            st_ = nullptr;
        }
    }
    ~Stmt() { sqlite3_finalize(st_); }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    bool ok() const { return st_ != nullptr; }
    sqlite3_stmt* get() const { return st_; }
    void Text(int idx, const std::string& v) { sqlite3_bind_text(st_, idx, v.c_str(), -1, SQLITE_TRANSIENT); }
    void Int64(int idx, long long v) { sqlite3_bind_int64(st_, idx, static_cast<sqlite3_int64>(v)); }
    int Step() { return st_ ? sqlite3_step(st_) : SQLITE_ERROR; }
    std::string ColText(int col) const {
        const unsigned char* t = sqlite3_column_text(st_, col);
        return t ? reinterpret_cast<const char*>(t) : "";
    }
    long long ColInt64(int col) const { return static_cast<long long>(sqlite3_column_int64(st_, col)); }

private:
    sqlite3_stmt* st_ = nullptr;
};

std::string MakeScramCredentialString(const std::string& password) {
    river::scram::Credential credential;
    if (!river::scram::MakeCredential(password, credential)) return "";
    return river::scram::Serialize(credential);
}

std::string LowerAscii(std::string value) {
    for (char& c : value)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return value;
}

// One-time initial password for /newuser: no 0/O/o, 1/l/I to avoid
// transcription mistakes. 56 symbols; rejection sampling keeps it uniform.
std::string GenerateInitialPassword(int length) {
    static const char kAlphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    constexpr unsigned kAlphabetSize = sizeof(kAlphabet) - 1;  // 56
    constexpr unsigned kLimit = 256 - (256 % kAlphabetSize);    // 224
    std::string out;
    unsigned char buf[64];
    while (static_cast<int>(out.size()) < length) {
        if (RAND_bytes(buf, sizeof(buf)) != 1) return "";
        for (unsigned char b : buf) {
            if (b >= kLimit) continue;
            out.push_back(kAlphabet[b % kAlphabetSize]);
            if (static_cast<int>(out.size()) == length) break;
        }
    }
    return IsStrongEnoughPassword(out) ? out : "";
}

// Backup codes and resume tokens are high-entropy random values: a plain
// SHA-256 with a domain prefix is enough (no password stretching needed).
std::string BackupCodeHash(const std::string& username, const std::string& normalizedCode) {
    return HashPassword("river-totp-backup|" + LowerAscii(username) + "|" + normalizedCode);
}

std::string EnrollmentHash(const std::string& username, const std::string& normalizedCode) {
    return HashPassword("river-enroll|" + LowerAscii(username) + "|" + normalizedCode);
}

std::string ResumeTokenHash(const std::string& token) {
    return HashPassword("river-resume|" + token);
}

}  // namespace

bool UserRepository::IsReservedUsername(const std::string& username) {
    const std::string lower = LowerAscii(username);
    return lower == "admin" || lower == "system" || lower == "server" ||
           lower == LowerAscii(river::AdminUsername());
}

void UserRepository::SetClock(std::function<long long()> clock) {
    std::lock_guard<std::mutex> lk(mutex_);
    clock_ = std::move(clock);
}

long long UserRepository::NowUnix() const {
    return clock_ ? clock_() : static_cast<long long>(std::time(nullptr));
}

UserRepository::~UserRepository() {
    Close();
}

bool UserRepository::Open(const std::string& dbPath) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ != nullptr) return true;
    if (sqlite3_open(dbPath.c_str(), &db_) != SQLITE_OK) {
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }
    // Tolerate brief concurrent access (e.g. check_db or backups) instead of failing instantly.
    sqlite3_busy_timeout(db_, 3000);
    return true;
}

void UserRepository::Close() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool UserRepository::ExecSQLLocked(const std::string& sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (err != nullptr) {
            std::cerr << "[DB] " << err << std::endl;
            sqlite3_free(err);
        }
        return false;
    }
    return true;
}

int UserRepository::SchemaVersionLocked() {
    sqlite3_stmt* st = nullptr;
    int version = 0;
    if (sqlite3_prepare_v2(db_, "PRAGMA user_version;", -1, &st, nullptr) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        version = sqlite3_column_int(st, 0);
    }
    sqlite3_finalize(st);
    return version;
}

bool UserRepository::SetSchemaVersionLocked(int version) {
    return ExecSQLLocked("PRAGMA user_version = " + std::to_string(version) + ";");
}

bool UserRepository::EnsureDefaultAdminLocked() {
    const std::string adminUsername = river::AdminUsername();
    if (UserExistsLocked(adminUsername)) return true;  // INSERT OR IGNORE semantics, skip PBKDF2
    const std::string adminCredential = MakeScramCredentialString(river::AdminDefaultPassword());
    if (adminCredential.empty()) return false;
    Stmt st(db_,
            "INSERT OR IGNORE INTO users (username, password_hash, first_login, hwid, is_admin) "
            "VALUES (?, ?, 0, NULL, 1);");
    if (!st.ok()) return false;
    st.Text(1, adminUsername);
    st.Text(2, adminCredential);
    return st.Step() == SQLITE_DONE;
}

bool UserRepository::MigrateV1CredentialsLocked() {
    // v1 stored "pbkdf2-sha256$iter$saltHex$hashHex" where hashHex is exactly the
    // SCRAM SaltedPassword, so every row converts without user action.
    std::vector<std::pair<std::string, std::string>> rows;
    {
        Stmt st(db_, "SELECT username, password_hash FROM users WHERE password_hash LIKE 'pbkdf2-sha256$%';");
        if (!st.ok()) return false;
        int rc;
        while ((rc = st.Step()) == SQLITE_ROW) rows.emplace_back(st.ColText(0), st.ColText(1));
        if (rc != SQLITE_DONE) return false;
    }
    for (const auto& [username, v1Hash] : rows) {
        river::scram::Credential credential;
        if (!river::scram::CredentialFromV1Hash(v1Hash, credential)) {
            // Leave the row untouched: that account cannot log in until an admin
            // runs /passwd, but one bad row must not keep the server down.
            std::cerr << "[DB] No se pudo migrar la credencial v1 de '" << username
                      << "'; requiere /passwd." << std::endl;
            continue;
        }
        const std::string serialized = river::scram::Serialize(credential);
        if (serialized.empty()) continue;
        Stmt up(db_, "UPDATE users SET password_hash=? WHERE username=?;");
        if (!up.ok()) return false;
        up.Text(1, serialized);
        up.Text(2, username);
        if (up.Step() != SQLITE_DONE) return false;
    }
    return true;
}

bool UserRepository::EnsureSettingsLocked() {
    if (!ExecSQLLocked(
            "CREATE TABLE IF NOT EXISTS server_settings ("
            "key TEXT PRIMARY KEY,"
            "value TEXT NOT NULL"
            ");"))
        return false;
    {
        Stmt st(db_, "SELECT value FROM server_settings WHERE key='fake_salt_secret';");
        if (!st.ok()) return false;
        const int rc = st.Step();
        if (rc == SQLITE_ROW && st.ColText(0).size() >= 32) {
            fakeSaltSecret_ = st.ColText(0);
            return true;
        }
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) return false;
    }
    // Generated once and kept: fake salts for unknown users must stay stable
    // across restarts, exactly like real salts do.
    const std::string secret = RandomHex(32);
    if (secret.size() != 64) return false;
    Stmt up(db_, "INSERT OR REPLACE INTO server_settings (key, value) VALUES ('fake_salt_secret', ?);");
    if (!up.ok()) return false;
    up.Text(1, secret);
    if (up.Step() != SQLITE_DONE) return false;
    fakeSaltSecret_ = secret;
    return true;
}

bool UserRepository::EnsureCaseInsensitiveUsernamesLocked() {
    // Existing names that differ only in letter case cannot get the unique
    // index. They are logged and kept (both accounts still log in with their
    // exact name); no new account or rename can add another variant because
    // UsernameTakenLocked compares with NOCASE anyway.
    std::vector<std::string> duplicates;
    {
        Stmt st(db_,
                "SELECT group_concat(username, ', ') FROM users "
                "GROUP BY username COLLATE NOCASE HAVING COUNT(*) > 1;");
        if (!st.ok()) return false;
        int rc;
        while ((rc = st.Step()) == SQLITE_ROW) duplicates.push_back(st.ColText(0));
        if (rc != SQLITE_DONE) return false;
    }
    for (const auto& group : duplicates) {
        std::cerr << "[DB] Cuentas cuyo nombre solo difiere en mayusculas/minusculas: " << group
                  << ". Se conservan; renombra o elimina las que sobren (/deluser)." << std::endl;
    }
    {
        Stmt st(db_, "SELECT username FROM users WHERE is_admin=0;");
        if (!st.ok()) return false;
        while (st.Step() == SQLITE_ROW) {
            const std::string name = st.ColText(0);
            if (IsReservedUsername(name))
                std::cerr << "[DB] La cuenta '" << name << "' usa un nombre reservado; considera eliminarla."
                          << std::endl;
        }
    }
    if (!duplicates.empty()) return true;
    return ExecSQLLocked(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase ON users(username COLLATE NOCASE);");
}

bool UserRepository::InitSchema() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;

    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return false;

    if (!ExecSQLLocked(
            "CREATE TABLE IF NOT EXISTS users ("
            "username TEXT PRIMARY KEY,"
            "password_hash TEXT NOT NULL,"
            "first_login INTEGER DEFAULT 1,"
            "hwid TEXT,"
            "is_admin INTEGER DEFAULT 0"
            ");")) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }

    if (!ExecSQLLocked(
            "CREATE TABLE IF NOT EXISTS banned_hwids ("
            "hwid TEXT PRIMARY KEY,"
            "reason TEXT,"
            "banned_at INTEGER"
            ");")) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }

    const int schemaVersion = SchemaVersionLocked();
    if (schemaVersion < 1) {
        char* alterErr = nullptr;
        int alterRc = sqlite3_exec(db_, "ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0;", nullptr, nullptr, &alterErr);
        if (alterRc != SQLITE_OK) {
            std::string msg = alterErr != nullptr ? alterErr : "unknown alter table error";
            if (alterErr != nullptr) sqlite3_free(alterErr);
            if (msg.find("duplicate column name") == std::string::npos) {
                std::cerr << "[DB] " << msg << std::endl;
                ExecSQLLocked("ROLLBACK;");
                return false;
            }
        } else if (alterErr != nullptr) {
            sqlite3_free(alterErr);
        }

        if (!SetSchemaVersionLocked(1)) {
            ExecSQLLocked("ROLLBACK;");
            return false;
        }
    }

    if (!ExecSQLLocked(
            "CREATE TABLE IF NOT EXISTS user_keys ("
            "username TEXT PRIMARY KEY,"
            "pubkey TEXT NOT NULL,"
            "updated_at INTEGER NOT NULL"
            ");") ||
        !ExecSQLLocked(
            "CREATE TABLE IF NOT EXISTS room_history ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "ts INTEGER NOT NULL,"
            "from_user TEXT NOT NULL,"
            "body TEXT NOT NULL"
            ");") ||
        !ExecSQLLocked(
            "CREATE TABLE IF NOT EXISTS offline_pm ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "to_user TEXT NOT NULL,"
            "from_user TEXT NOT NULL,"
            "ts INTEGER NOT NULL,"
            "envelope TEXT NOT NULL"
            ");") ||
        !ExecSQLLocked("CREATE INDEX IF NOT EXISTS idx_offline_pm_to ON offline_pm(to_user, id);")) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }

    if (SchemaVersionLocked() < 2) {
        if (!MigrateV1CredentialsLocked() || !SetSchemaVersionLocked(2)) {
            ExecSQLLocked("ROLLBACK;");
            return false;
        }
    }

    // v3: persistent settings (fake-salt secret) and case-insensitive
    // username uniqueness. Both steps are idempotent and run on every start.
    if (!EnsureSettingsLocked() || !EnsureCaseInsensitiveUsernamesLocked()) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    if (SchemaVersionLocked() < 3 && !SetSchemaVersionLocked(3)) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }

    // v4: two-factor authentication (tables only; idempotent).
    if (!EnsureTwoFactorTablesLocked() || (SchemaVersionLocked() < 4 && !SetSchemaVersionLocked(4))) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }

    // v5: device keys. Existing accounts start with no device and enroll the
    // first one they log in with (same trust-on-first-use as the HWID).
    if (!EnsureDeviceTablesLocked() || (SchemaVersionLocked() < 5 && !SetSchemaVersionLocked(5))) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }

    if (!EnsureDefaultAdminLocked()) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    return ExecSQLLocked("COMMIT;");
}

UserRecord UserRepository::FindUserByUsername(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    UserRecord record;
    if (db_ == nullptr) return record;

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT first_login, hwid, is_admin FROM users WHERE username=?;",
        -1, &st, nullptr);
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW) {
        record.found = true;
        record.firstLogin = sqlite3_column_int(st, 0);
        const unsigned char* hwid = sqlite3_column_text(st, 1);
        record.hwid = hwid ? reinterpret_cast<const char*>(hwid) : "";
        record.isAdmin = sqlite3_column_int(st, 2) == 1;
    }
    sqlite3_finalize(st);
    return record;
}

bool UserRepository::UpdateUserHwid(const std::string& username, const std::string& hwid) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE users SET hwid=? WHERE username=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, hwid.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool UserRepository::IsHwidBanned(const std::string& hwid) {
    if (hwid.empty()) return false;

    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT 1 FROM banned_hwids WHERE hwid=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, hwid.c_str(), -1, SQLITE_TRANSIENT);
    bool banned = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return banned;
}

bool UserRepository::BanHwid(const std::string& hwid, const std::string& reason) {
    if (hwid.empty()) return false;

    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(
        db_,
        "INSERT OR REPLACE INTO banned_hwids (hwid, reason, banned_at) VALUES (?, ?, ?);",
        -1, &st, nullptr);
    sqlite3_bind_text(st, 1, hwid.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)time(nullptr));
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool UserRepository::UnbanHwid(const std::string& hwid) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "DELETE FROM banned_hwids WHERE hwid=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, hwid.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool UserRepository::UserExistsLocked(const std::string& username) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT 1 FROM users WHERE username=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    bool exists = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return exists;
}

bool UserRepository::UsernameTakenLocked(const std::string& username, const std::string& exceptExact) {
    Stmt st(db_, "SELECT 1 FROM users WHERE username = ?1 COLLATE NOCASE AND username <> ?2 LIMIT 1;");
    if (!st.ok()) return true;  // fail closed
    st.Text(1, username);
    st.Text(2, exceptExact);
    const int rc = st.Step();
    return rc != SQLITE_DONE;  // a row, or an error (fail closed)
}

bool UserRepository::UsernameTaken(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return true;
    return UsernameTakenLocked(username, std::string());
}

std::string UserRepository::FakeSaltSecret() {
    std::lock_guard<std::mutex> lk(mutex_);
    return fakeSaltSecret_;
}

bool UserRepository::UserExists(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    return UserExistsLocked(username);
}

bool UserRepository::GetCredential(const std::string& username, river::scram::Credential& credential) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    Stmt st(db_, "SELECT password_hash FROM users WHERE username=?;");
    if (!st.ok()) return false;
    st.Text(1, username);
    if (st.Step() != SQLITE_ROW) return false;
    return river::scram::Parse(st.ColText(0), credential);
}

std::string UserRepository::NextSequentialUsernameLocked() {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT COALESCE(MAX(CAST(SUBSTR(username, 5) AS INTEGER)), 0) "
        "FROM users WHERE username GLOB 'user[0-9]*';",
        -1, &st, nullptr);
    int nextId = 1;
    if (sqlite3_step(st) == SQLITE_ROW)
        nextId = sqlite3_column_int(st, 0) + 1;
    sqlite3_finalize(st);
    return "user" + std::to_string(nextId);
}

bool UserRepository::CreateNextUser(std::string& createdUsername, std::string& initialPassword) {
    createdUsername.clear();
    initialPassword.clear();
    const std::string sharedPassword = river::DefaultUserPassword();
    std::string password = sharedPassword;
    if (password.empty()) {
        password = GenerateInitialPassword(kInitialPasswordChars);
        if (password.empty()) return false;
    }
    // PBKDF2 outside the DB lock.
    const std::string passwordHash = MakeScramCredentialString(password);
    if (passwordHash.empty()) return false;

    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;

    std::string candidate = NextSequentialUsernameLocked();
    // Skip names already taken in another letter case (e.g. "USER7").
    for (int i = 0; i < 1000 && (UsernameTakenLocked(candidate, std::string()) || IsReservedUsername(candidate)); ++i) {
        const int n = std::atoi(candidate.c_str() + 4);
        candidate = "user" + std::to_string(n + 1);
    }
    if (UsernameTakenLocked(candidate, std::string())) return false;

    Stmt st(db_,
            "INSERT INTO users (username, password_hash, first_login, hwid, is_admin) "
            "VALUES (?, ?, 1, NULL, 0);");
    if (!st.ok()) return false;
    st.Text(1, candidate);
    st.Text(2, passwordHash);
    if (st.Step() != SQLITE_DONE) return false;
    createdUsername = candidate;
    if (sharedPassword.empty()) initialPassword = password;
    return true;
}

bool UserRepository::ResetUserPassword(const std::string& username, const std::string& newPassword) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || username.empty() || newPassword.empty()) return false;

    sqlite3_stmt* st = nullptr;
    std::string passwordHash = MakeScramCredentialString(newPassword);
    if (passwordHash.empty()) return false;
    sqlite3_prepare_v2(
        db_,
        "UPDATE users SET password_hash=?, first_login=0 WHERE username=?;",
        -1, &st, nullptr);
    sqlite3_bind_text(st, 1, passwordHash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_) > 0;
    sqlite3_finalize(st);
    // A new password ends every resumable session of that account.
    if (ok) ExecWithTextLocked("DELETE FROM resume_tokens WHERE username=?;", username);
    return ok;
}

bool UserRepository::CompleteFirstLoginWithCredential(const std::string& oldUsername,
                                                      const std::string& newUsername,
                                                      int iterations,
                                                      const std::string& saltHex,
                                                      const std::string& storedKeyHex,
                                                      const std::string& serverKeyHex) {
    // Every credential the server stores uses the same iteration count, so the
    // challenge for an unknown user (fake salt, kDefaultIterations) looks the
    // same as a real one.
    if (iterations != river::scram::kDefaultIterations) return false;
    if (!IsValidUsername(newUsername) || IsReservedUsername(newUsername)) return false;
    river::scram::Credential credential;
    if (!river::scram::CredentialFromParts(iterations, saltHex, storedKeyHex, serverKeyHex, credential))
        return false;
    const std::string serialized = river::scram::Serialize(credential);
    if (serialized.empty()) return false;

    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || oldUsername.empty() || newUsername.empty()) return false;
    // Case-insensitive: "Admin"/"ALICE" cannot shadow "admin"/"alice".
    if (UsernameTakenLocked(newUsername, oldUsername)) return false;

    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return false;
    bool ok = false;
    {
        Stmt st(db_,
                "UPDATE users SET username=?, password_hash=?, first_login=0 "
                "WHERE username=? AND is_admin=0;");
        if (st.ok()) {
            st.Text(1, newUsername);
            st.Text(2, serialized);
            st.Text(3, oldUsername);
            ok = st.Step() == SQLITE_DONE && sqlite3_changes(db_) > 0;
        }
    }
    // The device that did the first login keeps its enrollment under the new
    // name (moved to a placeholder so the cleanup below does not drop it).
    const std::string movingTag = "\x01moving";
    if (ok) ok = ExecWithTextLocked("UPDATE user_devices SET username=? WHERE username=?;", movingTag, oldUsername);
    // The renamed account starts fresh: nothing else keyed by either name carries over.
    for (const char* sql : {"DELETE FROM user_keys WHERE username=?;", "DELETE FROM offline_pm WHERE to_user=?;",
                            "DELETE FROM user_totp WHERE username=?;", "DELETE FROM totp_backup_codes WHERE username=?;",
                            "DELETE FROM resume_tokens WHERE username=?;", "DELETE FROM device_enrollments WHERE username=?;",
                            "DELETE FROM user_devices WHERE username=?;"}) {
        for (const std::string* name : {&oldUsername, &newUsername}) {
            if (!ok) break;
            Stmt st(db_, sql);
            if (!st.ok()) { ok = false; break; }
            st.Text(1, *name);
            ok = st.Step() == SQLITE_DONE;
        }
    }
    if (ok) ok = ExecWithTextLocked("UPDATE user_devices SET username=? WHERE username=?;", newUsername, movingTag);
    if (!ok) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    return ExecSQLLocked("COMMIT;");
}

bool UserRepository::ResetUserHwid(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || username.empty()) return false;

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, "UPDATE users SET hwid=NULL WHERE username=?;", -1, &st, nullptr) != SQLITE_OK) {
        sqlite3_finalize(st);
        return false;
    }
    sqlite3_bind_text(st, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db_) > 0;
    sqlite3_finalize(st);
    return ok;
}

bool UserRepository::DeleteUser(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || username.empty()) return false;

    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return false;
    bool ok = false;
    {
        Stmt st(db_, "DELETE FROM users WHERE username=? AND is_admin=0;");
        if (st.ok()) {
            st.Text(1, username);
            ok = st.Step() == SQLITE_DONE && sqlite3_changes(db_) > 0;
        }
    }
    for (const char* sql : {"DELETE FROM user_keys WHERE username=?;", "DELETE FROM offline_pm WHERE to_user=?;",
                            "DELETE FROM user_totp WHERE username=?;", "DELETE FROM totp_backup_codes WHERE username=?;",
                            "DELETE FROM resume_tokens WHERE username=?;", "DELETE FROM device_enrollments WHERE username=?;",
                            "DELETE FROM user_devices WHERE username=?;"}) {
        if (!ok) break;
        Stmt st(db_, sql);
        if (!st.ok()) { ok = false; break; }
        st.Text(1, username);
        ok = st.Step() == SQLITE_DONE;
    }
    if (!ok) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    return ExecSQLLocked("COMMIT;");
}

std::vector<BannedHwidRecord> UserRepository::ListBannedHwids() {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<BannedHwidRecord> records;
    if (db_ == nullptr) return records;

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_,
                           "SELECT hwid, COALESCE(reason, ''), COALESCE(banned_at, 0) "
                           "FROM banned_hwids ORDER BY banned_at DESC;",
                           -1, &st, nullptr) != SQLITE_OK) {
        sqlite3_finalize(st);
        return records;
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        BannedHwidRecord record;
        const unsigned char* hwid = sqlite3_column_text(st, 0);
        const unsigned char* reason = sqlite3_column_text(st, 1);
        record.hwid = hwid ? reinterpret_cast<const char*>(hwid) : "";
        record.reason = reason ? reinterpret_cast<const char*>(reason) : "";
        record.bannedAt = static_cast<long long>(sqlite3_column_int64(st, 2));
        records.push_back(record);
    }
    sqlite3_finalize(st);
    return records;
}

std::vector<UserSummary> UserRepository::ListUsers() {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<UserSummary> users;
    if (db_ == nullptr) return users;

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_,
                           "SELECT username, is_admin, first_login, "
                           "CASE WHEN hwid IS NULL OR hwid = '' THEN 0 ELSE 1 END "
                           "FROM users ORDER BY username;",
                           -1, &st, nullptr) != SQLITE_OK) {
        sqlite3_finalize(st);
        return users;
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        UserSummary summary;
        const unsigned char* name = sqlite3_column_text(st, 0);
        summary.username = name ? reinterpret_cast<const char*>(name) : "";
        summary.isAdmin = sqlite3_column_int(st, 1) == 1;
        summary.firstLoginPending = sqlite3_column_int(st, 2) == 1;
        summary.hwidBound = sqlite3_column_int(st, 3) == 1;
        users.push_back(summary);
    }
    sqlite3_finalize(st);
    return users;
}

KeySetResult UserRepository::SetUserKey(const std::string& username, const std::string& pubKeyB64) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || username.empty() || pubKeyB64.empty()) return KeySetResult::Error;

    std::string previous;
    bool hadKey = false;
    {
        Stmt st(db_, "SELECT pubkey FROM user_keys WHERE username=?;");
        if (!st.ok()) return KeySetResult::Error;
        st.Text(1, username);
        const int rc = st.Step();
        if (rc == SQLITE_ROW) {
            previous = st.ColText(0);
            hadKey = true;
        } else if (rc != SQLITE_DONE) {
            return KeySetResult::Error;
        }
    }
    if (hadKey && previous == pubKeyB64) return KeySetResult::Unchanged;

    Stmt st(db_,
            "INSERT INTO user_keys (username, pubkey, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(username) DO UPDATE SET pubkey=excluded.pubkey, updated_at=excluded.updated_at;");
    if (!st.ok()) return KeySetResult::Error;
    st.Text(1, username);
    st.Text(2, pubKeyB64);
    st.Int64(3, static_cast<long long>(time(nullptr)));
    return st.Step() == SQLITE_DONE ? KeySetResult::Changed : KeySetResult::Error;
}

bool UserRepository::GetUserKey(const std::string& username, std::string& pubKeyB64) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    Stmt st(db_, "SELECT pubkey FROM user_keys WHERE username=?;");
    if (!st.ok()) return false;
    st.Text(1, username);
    if (st.Step() != SQLITE_ROW) return false;
    pubKeyB64 = st.ColText(0);
    return !pubKeyB64.empty();
}

bool UserRepository::AppendRoomMessage(const std::string& fromUser, long long ts, const std::string& textB64) {
    const std::string sealed = river::SealPayload(textB64);
    if (sealed.empty()) return false;

    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return false;
    bool ok = false;
    {
        Stmt st(db_, "INSERT INTO room_history (ts, from_user, body) VALUES (?, ?, ?);");
        if (st.ok()) {
            st.Int64(1, ts);
            st.Text(2, fromUser);
            st.Text(3, sealed);
            ok = st.Step() == SQLITE_DONE;
        }
    }
    if (ok) {
        Stmt st(db_,
                "DELETE FROM room_history WHERE id NOT IN "
                "(SELECT id FROM room_history ORDER BY id DESC LIMIT ?);");
        ok = st.ok();
        if (ok) {
            st.Int64(1, kRoomHistoryKeep);
            ok = st.Step() == SQLITE_DONE;
        }
    }
    if (!ok) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    return ExecSQLLocked("COMMIT;");
}

std::vector<RoomMessage> UserRepository::RecentRoomMessages(int limit) {
    std::vector<RoomMessage> out;
    if (limit <= 0) return out;
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return out;
    Stmt st(db_,
            "SELECT id, ts, from_user, body FROM "
            "(SELECT id, ts, from_user, body FROM room_history ORDER BY id DESC LIMIT ?) "
            "ORDER BY id ASC;");
    if (!st.ok()) return out;
    st.Int64(1, limit);
    while (st.Step() == SQLITE_ROW) {
        RoomMessage msg;
        msg.id = st.ColInt64(0);
        msg.ts = st.ColInt64(1);
        msg.fromUser = st.ColText(2);
        if (!river::OpenPayload(st.ColText(3), msg.textB64) || msg.textB64.empty()) continue;
        out.push_back(std::move(msg));
    }
    return out;
}

bool UserRepository::PruneExpiredOfflinePmsLocked() {
    Stmt st(db_, "DELETE FROM offline_pm WHERE ts < ?;");
    if (!st.ok()) return false;
    st.Int64(1, static_cast<long long>(time(nullptr)) - kOfflinePmTtlSeconds);
    return st.Step() == SQLITE_DONE;
}

OfflineQueueResult UserRepository::QueueOfflinePm(const std::string& toUser,
                                                  const std::string& fromUser,
                                                  long long ts,
                                                  const std::string& envelopeB64) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || toUser.empty() || fromUser.empty() || envelopeB64.empty())
        return OfflineQueueResult::Error;
    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return OfflineQueueResult::Error;
    auto fail = [&](OfflineQueueResult r) {
        ExecSQLLocked("ROLLBACK;");
        return r;
    };
    if (!PruneExpiredOfflinePmsLocked()) return fail(OfflineQueueResult::Error);
    {
        Stmt st(db_, "SELECT COUNT(*) FROM offline_pm WHERE to_user=?;");
        if (!st.ok()) return fail(OfflineQueueResult::Error);
        st.Text(1, toUser);
        if (st.Step() != SQLITE_ROW) return fail(OfflineQueueResult::Error);
        if (st.ColInt64(0) >= kOfflinePmPerRecipient) return fail(OfflineQueueResult::Full);
    }
    {
        Stmt st(db_, "SELECT COUNT(*) FROM offline_pm WHERE to_user=? AND from_user=?;");
        if (!st.ok()) return fail(OfflineQueueResult::Error);
        st.Text(1, toUser);
        st.Text(2, fromUser);
        if (st.Step() != SQLITE_ROW) return fail(OfflineQueueResult::Error);
        if (st.ColInt64(0) >= kOfflinePmPerSenderPerRecipient) return fail(OfflineQueueResult::SenderQuota);
    }
    {
        Stmt st(db_, "INSERT INTO offline_pm (to_user, from_user, ts, envelope) VALUES (?, ?, ?, ?);");
        if (!st.ok()) return fail(OfflineQueueResult::Error);
        st.Text(1, toUser);
        st.Text(2, fromUser);
        st.Int64(3, ts);
        st.Text(4, envelopeB64);
        if (st.Step() != SQLITE_DONE) return fail(OfflineQueueResult::Error);
    }
    return ExecSQLLocked("COMMIT;") ? OfflineQueueResult::Queued : OfflineQueueResult::Error;
}

std::vector<OfflinePm> UserRepository::TakeOfflinePms(const std::string& toUser) {
    std::vector<OfflinePm> out;
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || toUser.empty()) return out;
    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return out;
    bool ok = PruneExpiredOfflinePmsLocked();
    if (ok) {
        Stmt st(db_, "SELECT id, from_user, ts, envelope FROM offline_pm WHERE to_user=? ORDER BY id ASC;");
        ok = st.ok();
        if (ok) {
            st.Text(1, toUser);
            int rc;
            while ((rc = st.Step()) == SQLITE_ROW) {
                OfflinePm pm;
                pm.id = st.ColInt64(0);
                pm.fromUser = st.ColText(1);
                pm.ts = st.ColInt64(2);
                pm.envelopeB64 = st.ColText(3);
                out.push_back(std::move(pm));
            }
            ok = rc == SQLITE_DONE;
        }
    }
    if (ok) {
        Stmt st(db_, "DELETE FROM offline_pm WHERE to_user=?;");
        ok = st.ok();
        if (ok) {
            st.Text(1, toUser);
            ok = st.Step() == SQLITE_DONE;
        }
    }
    if (!ok || !ExecSQLLocked("COMMIT;")) {
        ExecSQLLocked("ROLLBACK;");
        out.clear();
    }
    return out;
}

int UserRepository::CountOfflinePms(const std::string& toUser) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return 0;
    Stmt st(db_, "SELECT COUNT(*) FROM offline_pm WHERE to_user=?;");
    if (!st.ok()) return 0;
    st.Text(1, toUser);
    return st.Step() == SQLITE_ROW ? static_cast<int>(st.ColInt64(0)) : 0;
}

// ---- Two-factor authentication ---------------------------------------------------

bool UserRepository::EnsureTwoFactorTablesLocked() {
    return ExecSQLLocked(
               "CREATE TABLE IF NOT EXISTS user_totp ("
               "username TEXT PRIMARY KEY COLLATE NOCASE,"
               "secret TEXT NOT NULL,"
               "last_step INTEGER NOT NULL DEFAULT 0,"
               "enabled_at INTEGER NOT NULL"
               ");") &&
           ExecSQLLocked(
               "CREATE TABLE IF NOT EXISTS totp_backup_codes ("
               "username TEXT NOT NULL COLLATE NOCASE,"
               "code_hash TEXT NOT NULL,"
               "PRIMARY KEY (username, code_hash)"
               ");") &&
           ExecSQLLocked(
               "CREATE TABLE IF NOT EXISTS resume_tokens ("
               "token_hash TEXT PRIMARY KEY,"
               "username TEXT NOT NULL COLLATE NOCASE,"
               "hwid TEXT NOT NULL,"
               "expires_at INTEGER NOT NULL"
               ");");
}

bool UserRepository::ExecWithTextLocked(const char* sql, const std::string& a, const std::string& b) {
    Stmt st(db_, sql);
    if (!st.ok()) return false;
    st.Text(1, a);
    if (!b.empty()) st.Text(2, b);
    return st.Step() == SQLITE_DONE;
}

bool UserRepository::HasTotp(const std::string& username) {
    // Only whether 2FA is configured, not whether the secret still opens:
    // after a THE_RIVER_AES_KEY rotation the secret is unreadable, and the
    // account must stay behind the second factor (backup codes still work;
    // /reset2fa re-enables plain logins) instead of silently dropping it.
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    Stmt st(db_, "SELECT 1 FROM user_totp WHERE username=?;");
    if (!st.ok()) return false;
    st.Text(1, username);
    return st.Step() == SQLITE_ROW;
}

bool UserRepository::GetTotp(const std::string& username, std::string& secret, long long& lastStep) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    Stmt st(db_, "SELECT secret, last_step FROM user_totp WHERE username=?;");
    if (!st.ok()) return false;
    st.Text(1, username);
    if (st.Step() != SQLITE_ROW) return false;
    // Text-safe sealed form (base64 fields): the binary form can contain NUL
    // bytes, which a TEXT bind would truncate.
    std::string opened;
    if (!river::OpenPayload(st.ColText(0), opened) || opened.empty()) return false;
    secret = opened;
    lastStep = st.ColInt64(1);
    return true;
}

bool UserRepository::EnableTotp(const std::string& username,
                                const std::string& secret,
                                long long acceptedStep,
                                const std::vector<std::string>& backupCodes) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || username.empty() || secret.empty()) return false;
    const std::string sealed = river::SealPayload(secret);
    if (sealed.empty()) return false;
    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return false;
    bool ok = ExecWithTextLocked("DELETE FROM totp_backup_codes WHERE username=?;", username);
    if (ok) {
        Stmt st(db_,
                "INSERT OR REPLACE INTO user_totp (username, secret, last_step, enabled_at) VALUES (?, ?, ?, ?);");
        ok = st.ok();
        if (ok) {
            st.Text(1, username);
            st.Text(2, sealed);
            st.Int64(3, acceptedStep);
            st.Int64(4, NowUnix());
            ok = st.Step() == SQLITE_DONE;
        }
    }
    for (const std::string& code : backupCodes) {
        if (!ok) break;
        ok = ExecWithTextLocked("INSERT OR IGNORE INTO totp_backup_codes (username, code_hash) VALUES (?, ?);",
                                username, BackupCodeHash(username, code));
    }
    if (!ok) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    return ExecSQLLocked("COMMIT;");
}

bool UserRepository::DisableTotp(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    if (!ExecSQLLocked("BEGIN IMMEDIATE;")) return false;
    bool ok = ExecWithTextLocked("DELETE FROM user_totp WHERE username=?;", username);
    const bool existed = ok && sqlite3_changes(db_) > 0;
    ok = ok && ExecWithTextLocked("DELETE FROM totp_backup_codes WHERE username=?;", username) &&
         ExecWithTextLocked("DELETE FROM resume_tokens WHERE username=?;", username);
    if (!ok) {
        ExecSQLLocked("ROLLBACK;");
        return false;
    }
    return ExecSQLLocked("COMMIT;") && existed;
}

bool UserRepository::AcceptTotpStep(const std::string& username, long long step) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    Stmt st(db_, "UPDATE user_totp SET last_step=? WHERE username=? AND last_step < ?;");
    if (!st.ok()) return false;
    st.Int64(1, step);
    st.Text(2, username);
    st.Int64(3, step);
    return st.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

bool UserRepository::ConsumeBackupCode(const std::string& username, const std::string& code) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || code.empty()) return false;
    return ExecWithTextLocked("DELETE FROM totp_backup_codes WHERE username=? AND code_hash=?;", username,
                              BackupCodeHash(username, code)) &&
           sqlite3_changes(db_) == 1;
}

int UserRepository::RemainingBackupCodes(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return 0;
    Stmt st(db_, "SELECT COUNT(*) FROM totp_backup_codes WHERE username=?;");
    if (!st.ok()) return 0;
    st.Text(1, username);
    return st.Step() == SQLITE_ROW ? static_cast<int>(st.ColInt64(0)) : 0;
}

bool UserRepository::IssueResumeToken(const std::string& username, const std::string& hwid, const std::string& token) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || token.empty()) return false;
    const long long now = NowUnix();
    {
        Stmt prune(db_, "DELETE FROM resume_tokens WHERE expires_at < ?;");
        if (prune.ok()) {
            prune.Int64(1, now);
            prune.Step();
        }
    }
    Stmt st(db_, "INSERT OR REPLACE INTO resume_tokens (token_hash, username, hwid, expires_at) VALUES (?, ?, ?, ?);");
    if (!st.ok()) return false;
    st.Text(1, ResumeTokenHash(token));
    st.Text(2, username);
    st.Text(3, hwid);
    st.Int64(4, now + kResumeTokenTtlSeconds);
    return st.Step() == SQLITE_DONE;
}

bool UserRepository::ConsumeResumeToken(const std::string& username, const std::string& hwid, const std::string& token) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || token.empty()) return false;
    Stmt st(db_, "DELETE FROM resume_tokens WHERE token_hash=? AND username=? AND hwid=? AND expires_at >= ?;");
    if (!st.ok()) return false;
    st.Text(1, ResumeTokenHash(token));
    st.Text(2, username);
    st.Text(3, hwid);
    st.Int64(4, NowUnix());
    return st.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

void UserRepository::RevokeResumeTokens(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ != nullptr) ExecWithTextLocked("DELETE FROM resume_tokens WHERE username=?;", username);
}

void UserRepository::RevokeResumeTokensForHwid(const std::string& hwid) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ != nullptr) ExecWithTextLocked("DELETE FROM resume_tokens WHERE hwid=?;", hwid);
}

void UserRepository::RevokeResumeTokensFor(const std::string& username, const std::string& hwid) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ != nullptr) ExecWithTextLocked("DELETE FROM resume_tokens WHERE username=? AND hwid=?;", username, hwid);
}

// ---- Device keys -------------------------------------------------------------------

bool UserRepository::EnsureDeviceTablesLocked() {
    return ExecSQLLocked(
               "CREATE TABLE IF NOT EXISTS user_devices ("
               "username TEXT NOT NULL COLLATE NOCASE,"
               "pubkey TEXT NOT NULL,"
               "added_at INTEGER NOT NULL,"
               "last_seen INTEGER NOT NULL,"
               "PRIMARY KEY (username, pubkey)"
               ");") &&
           ExecSQLLocked(
               "CREATE TABLE IF NOT EXISTS device_enrollments ("
               "username TEXT NOT NULL COLLATE NOCASE,"
               "code_hash TEXT NOT NULL,"
               "expires_at INTEGER NOT NULL,"
               "PRIMARY KEY (username, code_hash)"
               ");");
}

int UserRepository::CountDevices(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return 0;
    Stmt st(db_, "SELECT COUNT(*) FROM user_devices WHERE username=?;");
    if (!st.ok()) return 0;
    st.Text(1, username);
    return st.Step() == SQLITE_ROW ? static_cast<int>(st.ColInt64(0)) : 0;
}

bool UserRepository::TouchDevice(const std::string& username, const std::string& pubKeyB64) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || pubKeyB64.empty()) return false;
    Stmt st(db_, "UPDATE user_devices SET last_seen=? WHERE username=? AND pubkey=?;");
    if (!st.ok()) return false;
    st.Int64(1, NowUnix());
    st.Text(2, username);
    st.Text(3, pubKeyB64);
    return st.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

bool UserRepository::AddDevice(const std::string& username, const std::string& pubKeyB64) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || pubKeyB64.empty()) return false;
    const long long now = NowUnix();
    Stmt st(db_, "INSERT OR IGNORE INTO user_devices (username, pubkey, added_at, last_seen) VALUES (?, ?, ?, ?);");
    if (!st.ok()) return false;
    st.Text(1, username);
    st.Text(2, pubKeyB64);
    st.Int64(3, now);
    st.Int64(4, now);
    return st.Step() == SQLITE_DONE;
}

bool UserRepository::RemoveDevice(const std::string& username, const std::string& pubKeyB64) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr) return false;
    return ExecWithTextLocked("DELETE FROM user_devices WHERE username=? AND pubkey=?;", username, pubKeyB64) &&
           sqlite3_changes(db_) == 1;
}

std::vector<DeviceRecord> UserRepository::ListDevices(const std::string& username) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<DeviceRecord> out;
    if (db_ == nullptr) return out;
    Stmt st(db_, "SELECT pubkey, added_at, last_seen FROM user_devices WHERE username=? ORDER BY added_at;");
    if (!st.ok()) return out;
    st.Text(1, username);
    while (st.Step() == SQLITE_ROW) out.push_back(DeviceRecord{st.ColText(0), st.ColInt64(1), st.ColInt64(2)});
    return out;
}

bool UserRepository::IssueEnrollment(const std::string& username, const std::string& code) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || code.empty()) return false;
    const long long now = NowUnix();
    {
        Stmt prune(db_, "DELETE FROM device_enrollments WHERE expires_at < ?;");
        if (prune.ok()) {
            prune.Int64(1, now);
            prune.Step();
        }
    }
    Stmt st(db_, "INSERT OR REPLACE INTO device_enrollments (username, code_hash, expires_at) VALUES (?, ?, ?);");
    if (!st.ok()) return false;
    st.Text(1, username);
    st.Text(2, EnrollmentHash(username, code));
    st.Int64(3, now + kEnrollmentTtlSeconds);
    return st.Step() == SQLITE_DONE;
}

bool UserRepository::ConsumeEnrollment(const std::string& username, const std::string& code) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ == nullptr || code.empty()) return false;
    Stmt st(db_, "DELETE FROM device_enrollments WHERE username=? AND code_hash=? AND expires_at >= ?;");
    if (!st.ok()) return false;
    st.Text(1, username);
    st.Text(2, EnrollmentHash(username, code));
    st.Int64(3, NowUnix());
    return st.Step() == SQLITE_DONE && sqlite3_changes(db_) == 1;
}
