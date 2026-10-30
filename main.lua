#!/usr/bin/env lua

local uv = require("luv")
local cjson = require("cjson")
local socket = require("socket")
local ssl = require("ssl")

local CONFIG_FILE = "config.json"
local DATABASE_FILE = "/mnt/data/access_control/access.csv"

local TLS_DIRECTORY = "/mnt/data/access_control/tls"
local TLS_CA_FILE = TLS_DIRECTORY .. "/ca.crt"
local TLS_CERTIFICATE_FILE = TLS_DIRECTORY .. "/master.crt"
local TLS_PRIVATE_KEY_FILE = TLS_DIRECTORY .. "/master.key"

local HTTPS_API_PORT = 8443
local MAX_HTTP_BODY_BYTES = 64 * 1024
local MAX_HTTP_LINE_BYTES = 4 * 1024
local MAX_HTTP_HEADER_BYTES = 16 * 1024

local DEFAULT_CONFIG = {
    role = "slave",
    door_number = 3,
    master_address = "192.168.1.100",
    master_port = 8080,
    admin_web_origin = "",
    api_key = "",
    use_https = false,
    tls_master_cert_sha256 = "",
    reader1_enabled = true,
    reader2_enabled = true,
    door_mode = "secured_both_sides",
    unlock_time_ms = 3000,
    door_open_timeout_ms = 30000,
    door_contact_enabled = true,
    door_contact_active_state = "open",
    door_contact_input = 1,
    request_to_exit_enabled = false,
    request_to_exit_input = 2,
    request_to_exit_active_state = "high",
    alarm_relay_enabled = true,
    loki_enabled = true,
    learning_mode = false,
    loki_url = "http://192.168.1.200:3100",
    log_door_events_to_loki = true
}

local function load_config()
    local config = {}

    for key, value in pairs(DEFAULT_CONFIG) do
        config[key] = value
    end

    local file, open_error, open_errno = io.open(CONFIG_FILE, "r")

    if not file then
        if open_errno == 2 then return config end
        error("Could not open access control configuration: " ..
            tostring(open_error), 0)
    end

    local contents, read_error = file:read("*a")
    local closed, close_error = file:close()
    if not contents or not closed then
        error("Could not read access control configuration: " ..
            tostring(read_error or close_error), 0)
    end

    local ok, decoded = pcall(cjson.decode, contents)
    if not ok or type(decoded) ~= "table" then
        error("Invalid access control configuration JSON", 0)
    end

    local values = decoded.AppParam

    if type(values) == "table" then
        values = values.access_control or values
    end

    if type(values) ~= "table" then
        error("Invalid access control AppParam structure", 0)
    end
    for key, value in pairs(values) do
        config[key] = value
    end
    if config.role ~= "master" and config.role ~= "slave" then
        error("Invalid access control role", 0)
    end

    -- A Slave must authenticate the specific Master certificate in addition
    -- to verifying its CA. A package must not embed a device-specific pin.
    -- Accept either 64 hexadecimal digits or an OpenSSL colon-separated
    -- fingerprint. A missing/invalid pin fails closed before hardware starts.
    if config.role == "slave" and config.use_https then
        local fingerprint = config.tls_master_cert_sha256
        if type(fingerprint) ~= "string" then
            error("Slave HTTPS requires tls_master_cert_sha256", 0)
        end
        fingerprint = fingerprint:gsub(":", ""):lower()
        if #fingerprint ~= 64 or fingerprint:find("[^0-9a-f]") then
            error(
                "Slave HTTPS requires a valid 64-digit " ..
                "tls_master_cert_sha256 fingerprint", 0)
        end
        config.tls_master_cert_sha256 = fingerprint
    end
    return config
end

local CONFIG = load_config()
local RELAY1_VALUE = "/sys/kernel/bm82/relays/1/value"
local RELAY2_VALUE = "/sys/kernel/bm82/relays/2/value"
local RELAY_TIMER = uv.new_timer()
local DOOR_RELAY_ACTIVE = false

local DOOR_STATE = "UNKNOWN"
local CURRENT_DOOR_CONTACT_STATE = "unknown"
local DOOR_OPEN_TIMER = uv.new_timer()
local ALARM_ACTIVE = false
local ALARM_RETRY_TIMER = uv.new_timer()

local PENDING_AUTH = {
    reader1 = false,
    reader2 = false,
    rex = false
}

local AUTH_TIMERS = {
    reader1 = uv.new_timer(),
    reader2 = uv.new_timer(),
    rex = uv.new_timer()
}


local function log(message)
    print(message)

    -- Send messages to syslog as well, so they can be seen in the
    -- Barionet Flexa LOGS tab.
    local safe_message = tostring(message):gsub("'", "'\\''")
    os.execute("logger -t ACCESS_CONTROL '" .. safe_message .. "'")
end


-- Administrative proxy manager for the supported Flexa firmware.
-- Only the single firmware-owned proxy.conf include is modified.
local PROXY_SOURCE = "lighttpd/access_control_proxy.conf"
local PROXY_DEST = "/etc/lighttpd/conf.d/proxy.conf"
local PROXY_STAGE = "/etc/lighttpd/conf.d/.access_control_proxy.pending"
local PROXY_BACKUP = "/etc/lighttpd/conf.d/.access_control_proxy.backup"
-- Never write directly to the recoverable backup. This temporary is
-- recognizable as uncommitted data and cannot be used for rollback.
local PROXY_BACKUP_WRITING =
    "/etc/lighttpd/conf.d/.access_control_proxy.backup.writing"
local PROXY_DIR = "/etc/lighttpd/conf.d"
local PROXY_MARKER = "# ACCESS_CONTROL_FLEXA_MANAGED_PROXY_V2"
local PROXY_PROBE_PATH = "/__access_control_probe_v204"
local ADMIN_PROXY_READY = false

local function proxy_read(path)
    local fd, err, errno = io.open(path, "rb")
    if not fd then return nil, err, errno end
    local data, read_err = fd:read("*a")
    local closed, close_err = fd:close()
    if not data then return nil, read_err end
    if not closed then return nil, close_err end
    return data
end

local function proxy_missing(error, errno)
    return errno == 2 or
        (type(error) == "string" and error:match("^ENOENT:")) ~= nil
end

local function proxy_info(path)
    local info, err = uv.fs_lstat(path)
    if not info then
        if proxy_missing(err) then return false end
        return nil, tostring(err)
    end
    if info.type ~= "file" or info.uid ~= 0 then
        return nil, "Unsafe file object: " .. path
    end
    return info
end

local function proxy_sync_dir()
    local fd, err = uv.fs_open(PROXY_DIR, "r", 0)
    if not fd then return nil, err end
    local synced, sync_err = uv.fs_fsync(fd)
    local closed, close_err = uv.fs_close(fd)
    if not synced or not closed then
        return nil, sync_err or close_err
    end
    return true
end

local function proxy_write_exclusive(path, contents, mode, gid)
    local fd, err = uv.fs_open(path, "wx", tonumber("600", 8))
    if not fd then return nil, err end
    local n, write_err = 0, nil
    if #contents > 0 then
        n, write_err = uv.fs_write(fd, contents, 0)
    end
    local chmod_ok, chmod_err = uv.fs_fchmod(fd, mode)
    local chown_ok, chown_err = true, nil
    if gid ~= nil then
        chown_ok, chown_err = uv.fs_fchown(fd, 0, gid)
    end
    local sync_ok, sync_err = uv.fs_fsync(fd)
    local close_ok, close_err = uv.fs_close(fd)
    if n and n == #contents and chmod_ok and chown_ok and
        sync_ok and close_ok then
        return true
    end
    -- Only remove a file created exclusively by this call. Never remove
    -- a pre-existing path after an exclusive-open failure.
    local removed, remove_err = uv.fs_unlink(path)
    local failure = tostring(write_err or chmod_err or chown_err or
        sync_err or close_err or "incomplete write")
    if not removed then
        failure = failure .. "; cannot remove incomplete file: " ..
            tostring(remove_err)
    end
    return nil, failure
end

-- Recover an interrupted write of the *temporary* backup, never the
-- committed backup. The reserved path must still be a root-owned regular
-- file inside the trusted configuration directory.
local function proxy_cleanup_uncommitted_backup()
    local info, err = proxy_info(PROXY_BACKUP_WRITING)
    if info == nil then return nil, err end
    if not info then return true end
    -- An interrupted exclusive write may stop before or after fchmod,
    -- so the mode here is not stable. Trust the reserved filename only
    -- after verifying the parent directory is root-owned and not
    -- writable by another user (proxy_manage does this first).
    local removed, remove_err = uv.fs_unlink(PROXY_BACKUP_WRITING)
    if not removed then return nil, remove_err end
    return proxy_sync_dir()
end

local function proxy_normalize(s)
    return (s:gsub("\r\n", "\n"):gsub("\r", "\n"):
        gsub("^\n+", ""):gsub("\n+$", ""))
end

-- This is the exact manually-installed 2.0.3 configuration.
local PROXY_LEGACY = [[
$HTTP["url"] =~ "^/api/v1/(badges(/(download|update|delete))?|log(/download)?)$" {
    auth.require = (
        "/" => (
            "method" => "digest",
            "realm" => "Barix Login",
            "require" => "user=admin"
        )
    )

    proxy.server = (
        "" => (
            (
                "host" => "/var/run/access_control_admin/admin.sock"
            )
        )
    )
}
]]

local function proxy_classify(contents, packaged)
    if contents == nil then return "missing" end
    if proxy_normalize(contents) == "" then return "empty" end
    if proxy_normalize(contents) == proxy_normalize(packaged) then
        return "identical"
    end
    if proxy_normalize(contents) == proxy_normalize(PROXY_LEGACY) then
        return "legacy"
    end
    local head = proxy_normalize(contents):match("^([^\n]*)")
    if head == PROXY_MARKER or
        head == "# ACCESS_CONTROL_FLEXA_MANAGED_PROXY_V1" then
        return "managed_old"
    end
    return "external"
end

local function proxy_check_prerequisites()
    local cfg = proxy_read("/etc/lighttpd/modules.conf")
    if not cfg then return nil, "Cannot read modules.conf" end
    cfg = cfg:gsub("#[^\r\n]*", "")
    for _, token in ipairs({
        '"mod_auth"', '"mod_proxy"',
        'include "conf.d/proxy.conf"',
        'auth.backend = "htdigest"',
        'auth.backend.htdigest.userfile = "/barix/local/etc/.passwd"'
    }) do
        if not cfg:find(token, 1, true) then
            return nil, "Missing firmware lighttpd setting: " .. token
        end
    end
    local pw = proxy_read("/barix/local/etc/.passwd")
    if not pw then return nil, "Digest database unavailable" end
    local admin = false
    for line in pw:gmatch("[^\r\n]+") do
        local hash = line:match("^admin:Barix Login:([0-9a-fA-F]+)$")
        if hash and #hash == 32 then admin = true end
    end
    if not admin then return nil, "Digest admin credential missing" end
    local pid_text = proxy_read("/var/run/lighttpd.pid")
    local pid = pid_text and tonumber(pid_text:match("^%s*(%d+)%s*$"))
    if not pid or pid < 2 or pid % 1 ~= 0 then
        return nil, "Invalid lighttpd PID"
    end
    local comm = proxy_read("/proc/" .. pid .. "/comm")
    if not comm or comm:gsub("%s+$", "") ~= "lighttpd" then
        return nil, "lighttpd PID does not match process"
    end
    return pid
end

-- Role changes must be able to disable a managed proxy even when
-- the administrative Digest credential has been removed.
local function proxy_running_pid()
    local pid_text = proxy_read("/var/run/lighttpd.pid")
    local pid = pid_text and tonumber(pid_text:match("^%s*(%d+)%s*$"))
    if not pid or pid < 2 or pid % 1 ~= 0 then
        return nil, "Invalid lighttpd PID"
    end
    local comm = proxy_read("/proc/" .. pid .. "/comm")
    if not comm or comm:gsub("%s+$", "") ~= "lighttpd" then
        return nil, "lighttpd PID does not match process"
    end
    return pid
end

local function proxy_reload(pid)
    local result = os.execute("kill -USR1 " .. tostring(pid))
    return result == true or result == 0
end

local function proxy_validate_full()
    local result = os.execute(
        "/usr/sbin/lighttpd -tt -f /etc/lighttpd/lighttpd.conf")
    return result == true or result == 0
end

-- A backup always exists during replacement. If proxy.conf originally
-- did not exist, the backup is an empty, valid firmware include.
local function proxy_recover(packaged)
    local cleared, clear_err = proxy_cleanup_uncommitted_backup()
    if not cleared then return nil, clear_err end
    local backup_info, info_err = proxy_info(PROXY_BACKUP)
    if backup_info == nil then return nil, info_err end
    if not backup_info then return true, false end
    local old, old_err = proxy_read(PROXY_BACKUP)
    if old == nil then return nil, old_err end
    local dest_info, dest_err = proxy_info(PROXY_DEST)
    if dest_info == nil then return nil, dest_err end
    local current = dest_info and proxy_read(PROXY_DEST) or nil
    if dest_info and current == nil then
        return nil, "Cannot read active proxy during recovery"
    end
    if current == old then
        local ok, err = uv.fs_unlink(PROXY_BACKUP)
        if not ok then return nil, err end
        local synced, sync_err = proxy_sync_dir()
        if not synced then return nil, sync_err end
        return true, false
    end
    local kind = proxy_classify(current, packaged)
    if kind ~= "identical" and kind ~= "managed_old" and
        kind ~= "missing" then
        return nil, "Backup conflict; active proxy not recognized"
    end
    local ok, err = uv.fs_rename(PROXY_BACKUP, PROXY_DEST)
    if not ok then return nil, err end
    local synced, sync_err = proxy_sync_dir()
    if not synced then return nil, sync_err end
    log("Administrative proxy: interrupted transaction restored")
    return true, true
end

-- Used before requesting a reload. The old configuration remains in
-- memory until lighttpd receives its signal.
local function proxy_install(contents, packaged)
    local dest_info, dest_err = proxy_info(PROXY_DEST)
    if dest_info == nil then return nil, dest_err end
    local old = dest_info and proxy_read(PROXY_DEST) or ""
    if old == nil then return nil, "Cannot preserve active proxy" end
    local kind = proxy_classify(dest_info and old or nil, packaged)
    if kind == "external" or kind == "legacy" then
        return nil, "Refusing to modify unmanaged proxy"
    end
    local stage_info, stage_err = proxy_info(PROXY_STAGE)
    if stage_info == nil then return nil, stage_err end
    if stage_info then
        local previous = proxy_read(PROXY_STAGE)
        if previous == nil then return nil, "Unreadable stale stage" end
        if previous ~= contents then
            -- Remove only recognizable truncated writes of our own file.
            local truncated_ours = #contents > 0 and
                contents:sub(1, #previous) == previous
            local recognized_old = previous:match(
                "^# ACCESS_CONTROL_FLEXA_MANAGED_PROXY_V1") ~= nil or
                previous:match(
                "^# ACCESS_CONTROL_FLEXA_MANAGED_PROXY_V2") ~= nil
            if previous ~= "" and not truncated_ours and
                not recognized_old then
                return nil, "Unknown staged configuration; review required"
            end
            local ok, err = uv.fs_unlink(PROXY_STAGE)
            if not ok then return nil, err end
            stage_info = false
        end
    end
    if not stage_info then
        local ok, err = proxy_write_exclusive(
            PROXY_STAGE, contents, tonumber("644", 8))
        if not ok then return nil, "Stage creation failed: " .. tostring(err) end
    end
    local staged_meta, staged_err = proxy_info(PROXY_STAGE)
    if not staged_meta then return nil, staged_err or "Stage disappeared" end
    if staged_meta.mode % 512 ~= tonumber("644", 8) then
        local fixed, fix_err = uv.fs_chmod(PROXY_STAGE, tonumber("644", 8))
        if not fixed then return nil, fix_err end
        local syncfd, open_err = uv.fs_open(PROXY_STAGE, "r", 0)
        if not syncfd then return nil, open_err end
        local synced, sync_err = uv.fs_fsync(syncfd)
        uv.fs_close(syncfd)
        if not synced then return nil, sync_err end
    end
    local backup_info, backup_err = proxy_info(PROXY_BACKUP)
    if backup_info == nil then return nil, backup_err end
    if backup_info then return nil, "Unresolved proxy backup" end
    local cleared, clear_err = proxy_cleanup_uncommitted_backup()
    if not cleared then return nil, clear_err end
    local old_mode = dest_info and dest_info.mode % 512 or tonumber("644", 8)
    local old_gid = dest_info and dest_info.gid or 0
    -- Write, fsync and close the full backup before it becomes the
    -- recoverable committed backup. A crash mid-write leaves only .writing.
    local saved, save_err = proxy_write_exclusive(
        PROXY_BACKUP_WRITING, old, old_mode, old_gid)
    if not saved then return nil, "Backup creation failed: " .. tostring(save_err) end
    local synced, sync_err = proxy_sync_dir()
    if not synced then return nil, "Cannot synchronize backup: " .. tostring(sync_err) end
    local current = dest_info and proxy_read(PROXY_DEST) or nil
    if current ~= (dest_info and old or nil) then
        return nil, "Proxy changed during installation"
    end
    local backed, backed_err = uv.fs_rename(PROXY_BACKUP_WRITING, PROXY_BACKUP)
    if not backed then return nil, "Cannot commit backup: " .. tostring(backed_err) end
    local backup_durable, backup_sync_err = proxy_sync_dir()
    if not backup_durable then
        return nil, "Cannot synchronize committed backup: " ..
            tostring(backup_sync_err)
    end
    local ok, err = uv.fs_rename(PROXY_STAGE, PROXY_DEST)
    if not ok then return nil, "Atomic proxy replacement failed: " .. tostring(err) end
    local durable, durable_err = proxy_sync_dir()
    if not durable then return nil, "Cannot synchronize proxy: " .. tostring(durable_err) end
    if not proxy_validate_full() then
        return nil, "Full firmware lighttpd configuration rejected"
    end
    return true
end

local function proxy_finalize()
    local removed, err = uv.fs_unlink(PROXY_BACKUP)
    if not removed then return nil, err end
    return proxy_sync_dir()
end

-- Capture a bounded child response without passing credentials in argv.
-- Used only by the loopback readiness probe, never by card authorizations.
local function proxy_capture(command, args, input, callback)
    local out = uv.new_pipe(false)
    local incoming = input and uv.new_pipe(false) or nil
    local timer = uv.new_timer()
    if not out or (input and not incoming) or not timer then
        if out then out:close() end
        if incoming then incoming:close() end
        if timer then timer:close() end
        return callback(nil, "Cannot allocate probe process handles")
    end
    local parts, size = {}, 0
    local exited, eof, done, failed = false, false, false, nil
    local exit_code = -1
    local proc
    local function finish()
        if done or not exited or not eof then return end
        done = true
        timer:stop()
        timer:close()
        out:close()
        if incoming and not incoming:is_closing() then incoming:close() end
        if failed then return callback(nil, failed) end
        if exit_code ~= 0 then
            return callback(nil, "Probe process exit=" .. tostring(exit_code))
        end
        callback(table.concat(parts))
    end
    proc = uv.spawn(command, {args = args, stdio = {incoming, out, nil}},
        function(code)
            exited, exit_code = true, code
            proc:close()
            finish()
        end)
    if not proc then
        timer:close()
        out:close()
        if incoming then incoming:close() end
        return callback(nil, "Cannot start probe process: " .. command)
    end
    local started = timer:start(7000, 0, function()
        failed = "Probe process timed out"
        if not exited then proc:kill("sigkill") end
    end)
    if not started then
        failed = "Cannot start probe timeout"
        proc:kill("sigkill")
    end
    out:read_start(function(err, chunk)
        if err then failed = "Probe output read error" end
        if chunk then
            size = size + #chunk
            if size > 16384 then
                failed = "Probe output exceeds limit"
                if not exited then proc:kill("sigkill") end
            else
                parts[#parts + 1] = chunk
            end
        else
            eof = true
            finish()
        end
    end)
    if incoming then
        local request = incoming:write(input, function(err)
            if err then failed = "Probe input write error" end
            if not incoming:is_closing() then
                incoming:shutdown(function()
                    if not incoming:is_closing() then incoming:close() end
                end)
            end
        end)
        if not request then
            failed = "Cannot write probe input"
            incoming:close()
            if not exited then proc:kill("sigkill") end
        end
    end
end

local function proxy_md5(value, callback)
    -- MD5 is the existing firmware Digest algorithm, not a TLS algorithm.
    -- The HA1-derived material goes through stdin, never a shell or argv.
    proxy_capture("/usr/bin/openssl", {"dgst", "-md5"}, value,
        function(output, err)
            if not output then return callback(nil, err) end
            local hash = output:match("([0-9a-fA-F]+)%s*$")
            if not hash or #hash ~= 32 then
                return callback(nil, "Unsupported OpenSSL MD5 response")
            end
            callback(hash:lower())
        end)
end

local function proxy_digest_challenge(headers)
    local challenge
    for line in headers:gmatch("[^\r\n]+") do
        local name, value = line:match("^([^:]+):%s*(.*)$")
        if name and name:lower() == "www-authenticate" and
            value:sub(1, 7):lower() == "digest " then
            if challenge then return nil, "Multiple Digest challenges unsupported" end
            challenge = value:sub(8)
        end
    end
    if not challenge then return nil, "HTTP 401 without Digest challenge" end
    local fields = {}
    local function add(key, value)
        key = key:lower()
        if fields[key] ~= nil then return false end
        fields[key] = value
        return true
    end
    -- Parse only the challenge syntax supported by this firmware. Reject
    -- escapes, duplicate fields and unexpected syntax instead of guessing.
    local rest = challenge
    while rest:match("%S") do
        rest = rest:gsub("^%s+", "")
        local key, value, tail = rest:match('^([%w_-]+)%s*=%s*"([^"\\]*)"(.*)$')
        if not key then
            key, value, tail = rest:match('^([%w_-]+)%s*=%s*([^,%s"\\]+)(.*)$')
        end
        if not key or not add(key, value) then
            return nil, "Unsupported Digest challenge syntax"
        end
        if tail:match("^%s*$") then break end
        rest = tail:match("^%s*,%s*(.+)$")
        if not rest then return nil, "Malformed Digest challenge" end
    end
    if fields.realm ~= "Barix Login" or
        (fields.algorithm or "MD5"):upper() ~= "MD5" then
        return nil, "Unsupported Digest realm or algorithm"
    end
    local auth = false
    for qop in (fields.qop or ""):gmatch("[^,%s]+") do
        if qop == "auth" then auth = true end
    end
    if not auth or fields.userhash == "true" then
        return nil, "Unsupported Digest qop or userhash"
    end
    for _, key in ipairs({"nonce", "opaque"}) do
        local value = fields[key]
        if (key == "nonce" and (not value or value == "")) or
            (value and (#value > 512 or value:find('[%z\1-\31\127"\\]'))) then
            return nil, "Invalid Digest challenge value"
        end
    end
    return fields
end

local function proxy_probe(on_complete)
    local random = io.open("/dev/urandom", "rb")
    if not random then return on_complete(false, "Random source unavailable") end
    local data = random:read(16)
    random:close()
    if not data or #data ~= 16 then
        return on_complete(false, "Cannot generate probe challenge")
    end
    local bytes = {}
    for i = 1, #data do bytes[#bytes + 1] = string.format("%02x", data:byte(i)) end
    local hex = table.concat(bytes)
    local uri = PROXY_PROBE_PATH .. "?c=" .. hex
    local expected = "ACCESS_CONTROL_PROBE_V204:" .. hex
    local function request(authorization, callback)
        local args = {
            "--disable", "--noproxy", "*", "--silent", "--show-error",
            "--connect-timeout", "2", "--max-time", "5", "--include",
            "--write-out", "\nAC204_HTTP_STATUS:%{http_code}"
        }
        if authorization then
            args[#args + 1] = "--header"
            args[#args + 1] = "@-"
        end
        -- Never follow redirects or send authentication outside loopback.
        args[#args + 1] = "http://127.0.0.1" .. uri
        proxy_capture("/usr/bin/curl", args,
            authorization and (authorization .. "\n") or nil,
            function(output, err)
                if not output then return callback(nil, nil, nil, err) end
                local code = output:match("\nAC204_HTTP_STATUS:(%d%d%d)$")
                local raw = output:gsub("\nAC204_HTTP_STATUS:%d%d%d$", "")
                local headers, body = raw:match("^(.-)\r\n\r\n(.*)$")
                if not code or not headers then
                    return callback(nil, nil, nil, "Malformed probe HTTP response")
                end
                callback(tonumber(code), headers, body)
            end)
    end
    local function verify(code, headers, body, err)
        if not code then return on_complete(false, err) end
        if code ~= 200 then
            return on_complete(false, "Probe HTTP " .. tostring(code))
        end
        if body ~= expected then
            return on_complete(false, "Probe HTTP 200 with unexpected body")
        end
        on_complete(true)
    end
    request(nil, function(code, headers, body, err)
        if code ~= 401 then return verify(code, headers, body, err) end
        local challenge, parse_error = proxy_digest_challenge(headers)
        if not challenge then return on_complete(false, parse_error) end
        local credentials = proxy_read("/barix/local/etc/.passwd")
        local ha1
        for line in (credentials or ""):gmatch("[^\r\n]+") do
            local hash = line:match("^admin:Barix Login:([0-9a-fA-F]+)$")
            if hash and #hash == 32 then
                if ha1 then return on_complete(false, "Ambiguous Digest admin credential") end
                ha1 = hash:lower()
            end
        end
        credentials = nil
        if not ha1 then return on_complete(false, "Digest admin credential unavailable") end
        proxy_md5("GET:" .. uri, function(ha2, hash_error)
            if not ha2 then return on_complete(false, hash_error) end
            local material = ha1 .. ":" .. challenge.nonce ..
                ":00000001:" .. hex .. ":auth:" .. ha2
            ha1 = nil
            proxy_md5(material, function(response, response_error)
                if not response then return on_complete(false, response_error) end
                local header = 'Authorization: Digest username="admin", realm="Barix Login", ' ..
                    'nonce="' .. challenge.nonce .. '", uri="' .. uri .. '", ' ..
                    'algorithm=MD5, qop=auth, nc=00000001, cnonce="' .. hex .. '", ' ..
                    'response="' .. response .. '"'
                if challenge.opaque then
                    header = header .. ', opaque="' .. challenge.opaque .. '"'
                end
                request(header, verify)
            end)
        end)
    end)
end


local function proxy_manage(admin_socket_running)
    ADMIN_PROXY_READY = false
    local dir_info, dir_err = uv.fs_lstat(PROXY_DIR)
    if not dir_info or dir_info.type ~= "directory" or
        dir_info.uid ~= 0 then
        log("Administrative proxy: unsafe configuration directory: " ..
            tostring(dir_err))
        return
    end
    local dir_mode = dir_info.mode % 512
    if math.floor(dir_mode / 16) % 2 ~= 0 or
        math.floor(dir_mode / 2) % 2 ~= 0 then
        log("Administrative proxy: configuration directory is writable " ..
            "by non-root users")
        return
    end
    local desired = CONFIG.role == "master" and admin_socket_running and
        type(CONFIG.admin_web_origin) == "string" and
        CONFIG.admin_web_origin:match("^https?://[^/%s?#@]+$") ~= nil
    for _, name in ipairs({
        "fs_lstat", "fs_open", "fs_write", "fs_fchmod",
        "fs_fchown", "fs_fsync", "fs_close", "fs_rename",
        "fs_unlink", "fs_chmod"
    }) do
        if type(uv[name]) ~= "function" then
            log("Administrative proxy: missing luv capability: " .. name)
            return
        end
    end
    local packaged, source_err = proxy_read(PROXY_SOURCE)
    if not packaged or packaged:match("^([^\r\n]*)") ~= PROXY_MARKER then
        log("Administrative proxy: packaged configuration invalid: " ..
            tostring(source_err))
        return
    end
    local recovered, recovery_result = proxy_recover(packaged)
    if not recovered then
        log("Administrative proxy recovery failed: " .. tostring(recovery_result))
        return
    end
    local dest_info, dest_err = proxy_info(PROXY_DEST)
    if dest_info == nil then
        log("Administrative proxy: " .. tostring(dest_err))
        return
    end
    local installed = dest_info and proxy_read(PROXY_DEST) or nil
    if dest_info and installed == nil then
        log("Administrative proxy: cannot read active configuration")
        return
    end
    local kind = proxy_classify(installed, packaged)
    if recovery_result then
        local restore_pid, restore_err = proxy_running_pid()
        if not restore_pid or not proxy_reload(restore_pid) then
            log("Administrative proxy: recovery reload failed: " ..
                tostring(restore_err))
            return
        end
    end
    if not desired then
        if kind == "identical" or kind == "managed_old" then
            local ok, err = proxy_install("", packaged)
            if not ok then
                log("Administrative proxy deactivation failed: " .. tostring(err))
                return
            end
            local pid, pid_err = proxy_running_pid()
            if not pid or not proxy_reload(pid) then
                log("Administrative proxy: deactivation reload unavailable: " ..
                    tostring(pid_err))
                return
            end
            -- This process never starts an administrative socket as a
            -- Slave. A lighttpd reload is requested, but the absence of a
            -- reachable backend does not prove the running configuration
            -- has switched. Preserve an auditable warning.
            local cleaned, clean_err = proxy_finalize()
            if not cleaned then
                log("Administrative proxy: backup cleanup failed: " ..
                    tostring(clean_err))
                return
            end
            log("Administrative proxy: managed rule disabled on disk; " ..
                "lighttpd reload requested")
        elseif kind == "legacy" then
            log("Administrative proxy: manual legacy rule preserved")
        end
        return
    end
    if type(CONFIG.api_key) ~= "string" or
        not CONFIG.api_key:match("%S") or
        CONFIG.api_key == "example-secret-key" then
        log("Administrative proxy: valid API key must be configured")
        return
    end
    local pid, pid_err = proxy_check_prerequisites()
    if not pid then
        log("Administrative proxy: prerequisites failed: " .. tostring(pid_err))
        return
    end
    if kind ~= "missing" and not proxy_validate_full() then
        log("Administrative proxy: current firmware configuration invalid")
        return
    end
    if kind == "legacy" then
        -- Exact 2.0.3 rule is preserved, not adopted as a managed rule.
        -- This legacy configuration has no probe endpoint. Validated
        -- firmware configuration + Digest prereqs are required, but an
        -- authenticated browser acceptance test is still necessary.
        ADMIN_PROXY_READY = true
        log("Administrative proxy: legacy rule preserved; browser acceptance test required")
        return
    end
    if kind == "external" then
        log("Administrative proxy: refusing external configuration")
        return
    end
    local replaced = false
    if kind ~= "identical" then
        local installed_ok, installed_err = proxy_install(packaged, packaged)
        if not installed_ok then
            log("Administrative proxy install failed: " .. tostring(installed_err))
            local restored, restore_err = proxy_recover(packaged)
            if restored then proxy_reload(pid) else
                log("Administrative proxy recovery failed: " ..
                    tostring(restore_err))
            end
            return
        end
        replaced = true
        if not proxy_reload(pid) then
            log("Administrative proxy: lighttpd reload signal failed")
            local restored, restore_err = proxy_recover(packaged)
            if restored then proxy_reload(pid) else
                log("Administrative proxy recovery failed: " ..
                    tostring(restore_err))
            end
            return
        end
    end
    local function verified(ok, reason)
        if not ok then
            log("Administrative proxy: live probe failed: " .. tostring(reason))
            if replaced then
                local restored, restore_err = proxy_recover(packaged)
                if restored then proxy_reload(pid) else
                    log("Administrative proxy recovery failed: " ..
                        tostring(restore_err))
                end
            end
            return
        end
        if replaced then
            local cleaned, clean_err = proxy_finalize()
            if not cleaned then
                log("Administrative proxy backup cleanup failed: " ..
                    tostring(clean_err))
                return
            end
        end
        ADMIN_PROXY_READY = true
        log("Administrative proxy: active and verified")
    end
    local attempts = 0
    local reloaded_existing = false
    local function attempt_probe()
        attempts = attempts + 1
        proxy_probe(function(ok, reason)
            if ok then return verified(true) end
            if not replaced and attempts == 2 and not reloaded_existing then
                -- Disk and active lighttpd generation can differ after a
                -- crash between rename and reload. Retry one controlled
                -- reload; a successful signal alone never enables admin.
                reloaded_existing = true
                if not proxy_reload(pid) then
                    return verified(false, "Cannot reload existing proxy")
                end
            end
            if attempts >= 4 then return verified(false, reason) end
            local retry, create_err = uv.new_timer()
            if not retry then
                return verified(false, "Cannot allocate probe timer: " ..
                    tostring(create_err))
            end
            local started, timer_err = retry:start(500, 0, function()
                retry:stop()
                retry:close()
                attempt_probe()
            end)
            if not started then
                retry:close()
                return verified(false, "Probe timer failed: " ..
                    tostring(timer_err))
            end
        end)
    end
    attempt_probe()
end


-- ------------------------------------------------------------------
-- MASTER TLS FIRST-INSTALL PROVISIONING (v2.0.4 candidate)
-- New identities are built privately, verified and published atomically.
-- Existing identities are never rotated or overwritten automatically.
-- ------------------------------------------------------------------
local TLS_PARENT = "/mnt/data/access_control"
local TLS_STAGE = TLS_DIRECTORY .. ".creating"
local TLS_OPENSSL = "/usr/bin/openssl"
local TLS_STAGE_NAMES = {
    "ca.key", "ca.crt", "master.key", "master.csr", "master.crt",
    "ca.srl", "req.cnf", "server_ext.cnf"
}

local function tls_path_info(path)
    local info, err = uv.fs_lstat(path)
    if info then return info end
    if type(err) == "string" and err:match("^ENOENT:") then
        return false
    end
    return nil, tostring(err)
end

local function tls_safe_directory(path)
    local info, err = tls_path_info(path)
    if not info then return nil, err or "directory missing" end
    if info.type ~= "directory" or info.uid ~= 0 then
        return nil, "unsafe TLS directory: " .. path
    end
    local mode = info.mode % 512
    if math.floor(mode / 16) % 2 ~= 0 or
        math.floor(mode / 2) % 2 ~= 0 then
        return nil, "TLS directory writable by non-root users: " .. path
    end
    return true
end

local function tls_check_regular(path, private)
    local info, err = tls_path_info(path)
    if not info then return nil, err or "missing TLS file: " .. path end
    if info.type ~= "file" or info.uid ~= 0 then
        return nil, "unsafe TLS file: " .. path
    end
    local mode = info.mode % 512
    if math.floor(mode / 16) % 2 ~= 0 or
        math.floor(mode / 2) % 2 ~= 0 or
        (private and mode % 64 ~= 0) then
        return nil, "unsafe TLS file permissions: " .. path
    end
    return true
end

local function tls_sync_directory(path)
    local fd, err = uv.fs_open(path, "r", 0)
    if not fd then return nil, err end
    local ok, sync_err = uv.fs_fsync(fd)
    local closed, close_err = uv.fs_close(fd)
    if not ok or not closed then return nil, sync_err or close_err end
    return true
end

local function tls_write_exclusive(path, data)
    local fd, err = uv.fs_open(path, "wx", tonumber("600", 8))
    if not fd then return nil, err end
    local written, write_err = uv.fs_write(fd, data, 0)
    local synced, sync_err = uv.fs_fsync(fd)
    local closed, close_err = uv.fs_close(fd)
    if written ~= #data or not synced or not closed then
        return nil, write_err or sync_err or close_err or "short TLS write"
    end
    return true
end

-- Clean only known temporary files inside our root-owned private staging
-- directory. Unknown entries or non-regular objects stop recovery.
local function tls_cleanup_stage()
    local stage, err = tls_path_info(TLS_STAGE)
    if stage == nil then return nil, err end
    if not stage then return true end
    local safe, safe_err = tls_safe_directory(TLS_STAGE)
    if not safe then return nil, safe_err end
    for _, name in ipairs(TLS_STAGE_NAMES) do
        local path = TLS_STAGE .. "/" .. name
        local info, info_err = tls_path_info(path)
        if info == nil then return nil, info_err end
        if info then
            if info.type ~= "file" or info.uid ~= 0 then
                return nil, "unrecognized TLS staging object: " .. path
            end
            local deleted, delete_err = uv.fs_unlink(path)
            if not deleted then return nil, delete_err end
        end
    end
    -- rmdir fails closed if staging contains anything unexpected.
    local removed, remove_err = uv.fs_rmdir(TLS_STAGE)
    if not removed then return nil, "cannot clear TLS staging: " .. tostring(remove_err) end
    return tls_sync_directory(TLS_PARENT)
end

local function tls_get_device_ips()
    if type(uv.interface_addresses) ~= "function" then
        return nil, "interface_addresses unavailable"
    end
    local interfaces, err = uv.interface_addresses()
    if not interfaces then return nil, tostring(err) end
    local ips, seen = {}, {}
    for _, addresses in pairs(interfaces) do
        for _, item in ipairs(addresses) do
            local ip = item.ip
            if item.internal == false and type(ip) == "string" and
                ip:match("^%d+%.%d+%.%d+%.%d+$") then
                local count, valid = 0, true
                for number in ip:gmatch("%d+") do
                    count = count + 1
                    if tonumber(number) > 255 then valid = false end
                end
                if valid and count == 4 and not seen[ip] then
                    ips[#ips + 1] = ip
                    seen[ip] = true
                end
            end
        end
    end
    table.sort(ips)
    if #ips == 0 then return nil, "no non-loopback IPv4 address" end
    return ips
end

-- No shell is involved: OpenSSL receives an explicit argv. It runs in a
-- child process so RSA key generation cannot block door/reader callbacks.
local function tls_openssl(args, on_complete)
    local finished, timed_out = false, false
    local process, timer
    process = uv.spawn(TLS_OPENSSL, {
        args = args,
        stdio = {nil, nil, nil}
    }, function(exit_code, signal)
        if finished then return end
        finished = true
        if timer then timer:stop(); timer:close() end
        process:close()
        on_complete(not timed_out and exit_code == 0,
            timed_out and "OpenSSL deadline exceeded" or
            (exit_code ~= 0 and "OpenSSL command failed" or nil))
    end)
    if not process then
        return on_complete(false, "cannot start " .. TLS_OPENSSL)
    end
    timer = uv.new_timer()
    if not timer then
        timed_out = true
        process:kill(9)
        return -- on_complete runs in the process exit callback
    end
    local started = timer:start(60000, 0, function()
        timed_out = true
        process:kill(9)
    end)
    if not started then
        timed_out = true
        process:kill(9)
    end
end

local function tls_check_new_files(directory)
    for _, entry in ipairs({
        {"ca.key", true}, {"ca.crt", false},
        {"master.key", true}, {"master.crt", false}
    }) do
        local path = directory .. "/" .. entry[1]
        local safe, err = tls_check_regular(path, entry[2])
        if not safe then return nil, err end
        local fd, open_err = uv.fs_open(path, "r", 0)
        if not fd then return nil, open_err end
        local synced, sync_err = uv.fs_fsync(fd)
        local closed, close_err = uv.fs_close(fd)
        if not synced or not closed then return nil, sync_err or close_err end
    end
    return tls_sync_directory(directory)
end

local function tls_generate_master_identity(on_complete)
    local parent_ok, parent_err = tls_safe_directory(TLS_PARENT)
    if not parent_ok then return on_complete(false, parent_err) end
    -- Prevent long-lived identities with a firmware clock at epoch.
    if os.time() < 1704067200 then
        return on_complete(false, "device clock must be set before creating TLS identity")
    end
    local cleared, clear_err = tls_cleanup_stage()
    if not cleared then return on_complete(false, clear_err) end
    local existing, existing_err = tls_path_info(TLS_DIRECTORY)
    if existing == nil then return on_complete(false, existing_err) end
    if existing then
        local ok, err = tls_safe_directory(TLS_DIRECTORY)
        if not ok then return on_complete(false, err) end
        -- An empty TLS directory is not an identity. rmdir succeeds only
        -- when it is truly empty; it never deletes unknown data.
        local found_any = false
        for _, filename in ipairs({"ca.crt", "master.crt", "master.key", "ca.key"}) do
            local info, info_err = tls_path_info(TLS_DIRECTORY .. "/" .. filename)
            if info == nil then return on_complete(false, info_err) end
            if info then found_any = true end
        end
        if not found_any then
            local removed, remove_err = uv.fs_rmdir(TLS_DIRECTORY)
            if not removed then
                return on_complete(false, "TLS directory has unknown contents: " ..
                    tostring(remove_err))
            end
            local synced, sync_err = tls_sync_directory(TLS_PARENT)
            if not synced then return on_complete(false, sync_err) end
            existing = false
        end
    end
    if existing then
        for _, item in ipairs({
            {"ca.crt", false}, {"master.crt", false},
            {"master.key", true}
        }) do
            local good, file_err = tls_check_regular(
                TLS_DIRECTORY .. "/" .. item[1], item[2])
            if not good then return on_complete(false, file_err) end
        end
        local key_info, key_err = tls_path_info(TLS_DIRECTORY .. "/ca.key")
        if key_info == nil then return on_complete(false, key_err) end
        if key_info then
            local good, file_err = tls_check_regular(TLS_DIRECTORY .. "/ca.key", true)
            if not good then return on_complete(false, file_err) end
        end
        -- Validate the CA chain. ssl.newcontext subsequently checks key/cert.
        return tls_openssl({"verify", "-CAfile", TLS_CA_FILE,
            "-purpose", "sslserver", TLS_CERTIFICATE_FILE}, on_complete)
    end

    local ips, ip_err = tls_get_device_ips()
    if not ips then return on_complete(false, ip_err) end
    local created, create_err = uv.fs_mkdir(TLS_STAGE, tonumber("700", 8))
    if not created then return on_complete(false, create_err) end
    local ok1, err1 = tls_write_exclusive(TLS_STAGE .. "/req.cnf",
        "[req]\ndistinguished_name=dn\n[dn]\n")
    local ext = "[v3_server]\n" ..
        "basicConstraints=critical,CA:FALSE\n" ..
        "keyUsage=critical,digitalSignature,keyEncipherment\n" ..
        "extendedKeyUsage=serverAuth\n" ..
        "subjectAltName=" ..
        table.concat((function()
            local names = {}
            for _, ip in ipairs(ips) do names[#names + 1] = "IP:" .. ip end
            return names
        end)(), ",") .. "\n"
    local ok2, err2 = tls_write_exclusive(TLS_STAGE .. "/server_ext.cnf", ext)
    if not ok1 or not ok2 then
        return on_complete(false, tostring(err1 or err2))
    end
    local commands = {
        {"req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes",
            "-sha256", "-days", "3650", "-batch",
            "-config", TLS_STAGE .. "/req.cnf", "-subj", "/CN=Barionet Flexa Local CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", TLS_STAGE .. "/ca.key", "-out", TLS_STAGE .. "/ca.crt"},
        {"req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-batch", "-config", TLS_STAGE .. "/req.cnf",
            "-subj", "/CN=" .. ips[1],
            "-keyout", TLS_STAGE .. "/master.key",
            "-out", TLS_STAGE .. "/master.csr"},
        {"x509", "-req", "-in", TLS_STAGE .. "/master.csr",
            "-CA", TLS_STAGE .. "/ca.crt", "-CAkey", TLS_STAGE .. "/ca.key",
            "-CAcreateserial", "-days", "825", "-sha256",
            "-extfile", TLS_STAGE .. "/server_ext.cnf", "-extensions", "v3_server",
            "-out", TLS_STAGE .. "/master.crt"},
        {"verify", "-CAfile", TLS_STAGE .. "/ca.crt", "-purpose",
            "sslserver", "-verify_ip", ips[1], TLS_STAGE .. "/master.crt"},
        {"x509", "-in", TLS_STAGE .. "/master.crt", "-noout",
            "-checkend", "86400"}
    }
    local function advance(i)
        if i <= #commands then
            tls_openssl(commands[i], function(success, failure)
                if not success then
                    return on_complete(false, "OpenSSL step " .. i .. ": " ..
                        tostring(failure))
                end
                if i == 1 then
                    local fixed = uv.fs_chmod(TLS_STAGE .. "/ca.key", tonumber("600", 8))
                    if not fixed then return on_complete(false, "cannot secure CA key") end
                elseif i == 2 then
                    local fixed = uv.fs_chmod(TLS_STAGE .. "/master.key", tonumber("600", 8))
                    if not fixed then return on_complete(false, "cannot secure server key") end
                end
                advance(i + 1)
            end)
            return
        end
        -- Remove auxiliary data; only CA+server material is committed.
        for _, name in ipairs({"req.cnf", "server_ext.cnf", "master.csr", "ca.srl"}) do
            local path = TLS_STAGE .. "/" .. name
            local info, err = tls_path_info(path)
            if info == nil then return on_complete(false, err) end
            if info then
                if info.type ~= "file" or info.uid ~= 0 then
                    return on_complete(false, "unsafe staging auxiliary")
                end
                local removed, remove_err = uv.fs_unlink(path)
                if not removed then return on_complete(false, remove_err) end
            end
        end
        -- Certificate files can be world-readable; private keys cannot.
        for _, name in ipairs({"ca.crt", "master.crt"}) do
            local changed, change_err = uv.fs_chmod(
                TLS_STAGE .. "/" .. name, tonumber("644", 8))
            if not changed then return on_complete(false, change_err) end
        end
        local safe, safe_err = tls_check_new_files(TLS_STAGE)
        if not safe then return on_complete(false, safe_err) end
        local absent, absent_err = tls_path_info(TLS_DIRECTORY)
        if absent ~= false then
            return on_complete(false, absent_err or "TLS identity appeared during creation")
        end
        local synced, sync_err = tls_sync_directory(TLS_PARENT)
        if not synced then return on_complete(false, sync_err) end
        local moved, move_err = uv.fs_rename(TLS_STAGE, TLS_DIRECTORY)
        if not moved then return on_complete(false, move_err) end
        local durable, durable_err = tls_sync_directory(TLS_PARENT)
        if not durable then return on_complete(false, durable_err) end
        log("Master TLS: new device identity generated and preserved")
        log("Master TLS: SAN IPv4 addresses: " .. table.concat(ips, ", "))
        return on_complete(true)
    end
    advance(1)
end

local function create_tls_server_context()
    local context, error_message =
        ssl.newcontext({
            mode = "server",
            protocol = "tlsv1_2",
            certificate = TLS_CERTIFICATE_FILE,
            key = TLS_PRIVATE_KEY_FILE,
            options = "all"
        })

    if not context then
        log(
            "Could not create TLS server context: "
            .. tostring(error_message)
        )

        return nil
    end

    return context
end

local function create_tls_client_context()
    local context, error_message =
        ssl.newcontext({
            mode = "client",
            protocol = "tlsv1_2",
            cafile = TLS_CA_FILE,
            verify = "peer",
            options = "all"
        })

    if not context then
        log(
            "Could not create TLS client context: "
            .. tostring(error_message)
        )

        return nil
    end

    return context
end

-- ------------------------------------------------------------------
-- MASTER RAM EVENT LOG
-- ------------------------------------------------------------------

local MASTER_EVENTS = {}
local MAX_MASTER_EVENTS = 500

-- ------------------------------------------------------------------
-- LOKI EVENT QUEUE
-- ------------------------------------------------------------------

local LOKI_QUEUE = {}
local MAX_LOKI_QUEUE = 100
local LAST_LOKI_SECOND = nil
local LOKI_SEQUENCE = 0

local function record_master_event(event)
    if CONFIG.role ~= "master" then
        return
    end

    local now = os.time()
    event.timestamp = os.date("!%Y-%m-%dT%H:%M:%SZ", now)

    -- Keep the event in the master RAM log.
    MASTER_EVENTS[#MASTER_EVENTS + 1] = event

    if #MASTER_EVENTS > MAX_MASTER_EVENTS then
        table.remove(MASTER_EVENTS, 1)
    end

    -- Door events are always kept in the master RAM log.
    -- Forward them to Loki only when the option is enabled.
    local is_door_event =
        event.event_type == "door_open"
        or event.event_type == "door_closed"
        or event.event_type == "door_forced_open"
        or event.event_type == "door_held_open"

    local send_to_loki =
        CONFIG.loki_enabled
        and (
            not is_door_event
            or CONFIG.log_door_events_to_loki
        )

    if send_to_loki then
        if #LOKI_QUEUE >= MAX_LOKI_QUEUE then
            table.remove(LOKI_QUEUE, 1)
        end

        if now == LAST_LOKI_SECOND then
            LOKI_SEQUENCE = LOKI_SEQUENCE + 1
        else
            LAST_LOKI_SECOND = now
            LOKI_SEQUENCE = 0
        end

        LOKI_QUEUE[#LOKI_QUEUE + 1] = {
            event = event,
            timestamp_ns = tostring(now) .. string.format("%09d", LOKI_SEQUENCE)
        }
    end
end

local function build_loki_payload(item)
    return cjson.encode({
        streams = {
            {
                stream = {
                    app = "access_control",
                    source = "m82"
                },
                values = {
                    {
                        item.timestamp_ns,
                        cjson.encode(item.event)
                    }
                }
            }
        }
    })
end

local function send_loki_item(item, on_complete)
    local ok, payload = pcall(build_loki_payload, item)

    if not ok then
        log("Loki: could not encode event")
        on_complete(false)
        return
    end

    local url = tostring(CONFIG.loki_url or ""):gsub("/+$", "")
        .. "/loki/api/v1/push"

    local stdin_pipe = uv.new_pipe(false)
    local process

    process = uv.spawn("/usr/bin/curl", {
        args = {
            "--silent",
            "--show-error",
            "--fail",
            "--connect-timeout", "1",
            "--max-time", "3",
            "--output", "/dev/null",
            "--header", "Content-Type: application/json",
            "--data-binary", "@-",
            url
        },

        stdio = { stdin_pipe, nil, nil }
    }, function(exit_code, term_signal)
        process:close()
        on_complete(exit_code == 0)
    end)

    if not process then
        stdin_pipe:close()
        log("Loki: could not start curl")
        on_complete(false)
        return
    end

    stdin_pipe:write(payload)

    stdin_pipe:shutdown(function()
        stdin_pipe:close()
    end)
end

local function csv_escape(value)
    if value == nil then
        return ""
    end

    value = tostring(value)

    if value:find('[,"\r\n]') then
        value = '"' .. value:gsub('"', '""') .. '"'
    end

    return value
end

local function get_master_log_csv()
    local lines = {
        "timestamp,event_type,door,reader,authorization_source,badge_id,name,result,source_device"
    }

    for _, event in ipairs(MASTER_EVENTS) do
        lines[#lines + 1] = table.concat({
            csv_escape(event.timestamp),
            csv_escape(event.event_type),
            csv_escape(event.door),
            csv_escape(event.reader),
            csv_escape(event.authorization_source),
            csv_escape(event.badge_id),
            csv_escape(event.name),
            csv_escape(event.result),
            csv_escape(event.source_device)
        }, ",")
    end

    return table.concat(lines, "\n") .. "\n"
end

-- ------------------------------------------------------------------
-- WIEGAND UTILITIES
-- ------------------------------------------------------------------

local function extract_bits(data)
    local value = 0

    for i = 1, #data do
        value = value * 256 + data[i]
    end

    return value
end

local function extract_card_number(data, bit_count)
    local payload_bits

    if bit_count == 26 then
        payload_bits = 24
    elseif bit_count == 34 then
        payload_bits = 32
    else
        return nil, "unsupported Wiegand format: "
            .. tostring(bit_count) .. " bits"
    end

    local raw_value = extract_bits(data)

    if raw_value >= 2 ^ bit_count then
        return nil, "Wiegand frame contains unexpected high bits"
    end

    -- Each group includes half the payload and its parity bit.
    local group_bits = math.floor(payload_bits / 2) + 1
    local group_base = 2 ^ group_bits

    local upper_group = math.floor(raw_value / group_base)
    local lower_group = raw_value % group_base

    local upper_parity = 0
    local lower_parity = 0

    for i = 1, group_bits do
        upper_parity = (upper_parity + upper_group % 2) % 2
        lower_parity = (lower_parity + lower_group % 2) % 2

        upper_group = math.floor(upper_group / 2)
        lower_group = math.floor(lower_group / 2)
    end

    if upper_parity ~= 0 then
        return nil, "invalid Wiegand even parity"
    end

    if lower_parity ~= 1 then
        return nil, "invalid Wiegand odd parity"
    end

    -- Remove both parity positions, preserving the full payload.
    local card_number =
        math.floor(raw_value / 2) % (2 ^ payload_bits)

    if card_number > 0xFFFFFF then
        return nil, "34-bit identifier exceeds supported 24-bit range"
    end

    return card_number
end

-- ------------------------------------------------------------------
-- ACCESS CONTROL LOGIC
-- ------------------------------------------------------------------

local function has_pending_authorization()
    return
        PENDING_AUTH.reader1
        or PENDING_AUTH.reader2
        or PENDING_AUTH.rex
end

local function get_pending_authorization_info()
    local sources = {}
    local reader = nil
    local reader_count = 0

    if PENDING_AUTH.reader1 then
        sources[#sources + 1] = "reader1"
        reader = 1
        reader_count = reader_count + 1
    end

    if PENDING_AUTH.reader2 then
        sources[#sources + 1] = "reader2"
        reader = 2
        reader_count = reader_count + 1
    end

    if PENDING_AUTH.rex then
        sources[#sources + 1] = "rex"
    end

    if #sources == 0 then
        return nil, nil
    end

    -- If both readers authorized the opening, there is no single
    -- reader number that can truthfully represent the event.
    if reader_count ~= 1 then
        reader = nil
    end

    return table.concat(sources, "+"), reader
end

local function clear_pending_authorizations()
    PENDING_AUTH.reader1 = false
    PENDING_AUTH.reader2 = false
    PENDING_AUTH.rex = false

    AUTH_TIMERS.reader1:stop()
    AUTH_TIMERS.reader2:stop()
    AUTH_TIMERS.rex:stop()
end

local function start_authorization_window(source)
    local timer = AUTH_TIMERS[source]

    if timer == nil then
        log("Invalid authorization source: " .. tostring(source))
        return
    end

    PENDING_AUTH[source] = true
    DOOR_STATE = "AUTHORIZED"

    log("Door state: AUTHORIZED - source: " .. tostring(source))

    timer:stop()

    timer:start(CONFIG.unlock_time_ms, 0, function()
        PENDING_AUTH[source] = false

        -- Só termina o estado AUTHORIZED se já não existir
        -- nenhuma outra autorização válida.
        if not has_pending_authorization()
            and DOOR_STATE == "AUTHORIZED" then
            if not CONFIG.door_contact_enabled
                or CURRENT_DOOR_CONTACT_STATE == "closed" then
                DOOR_STATE = "CLOSED_SECURE"
                log("Door state: CLOSED_SECURE - authorization expired")
            else
                DOOR_STATE = "OPEN_UNAUTHORIZED"
                log(
                    "Door state: OPEN_UNAUTHORIZED"
                    .. " - authorization expired while door open"
                )
            end
        end
    end)
end

local function deactivate_door_relay(force)
    if not force and not DOOR_RELAY_ACTIVE then
        return true
    end

    local relay

    local success, error_message = pcall(function()
        local open_error
        relay, open_error = io.open(RELAY1_VALUE, "w")

        if not relay then
            error(
                "Could not open relay file for writing: "
                .. tostring(open_error),
                0
            )
        end

        local written, write_error = relay:write("0")

        -- Close even when write() reports a failure.
        local closed, close_error = relay:close()
        relay = nil

        if not written then
            error(
                "Could not write door relay value: "
                .. tostring(write_error),
                0
            )
        end

        if not closed then
            error(
                "Could not close door relay file: "
                .. tostring(close_error),
                0
            )
        end

        DOOR_RELAY_ACTIVE = false
        log("Relay deactivated")

        if DOOR_STATE == "CLOSED_RELAY_ERROR"
            and CURRENT_DOOR_CONTACT_STATE == "closed" then
            DOOR_STATE = "CLOSED_SECURE"
            log("Door state: CLOSED_SECURE - relay shutdown recovered")
        end
    end)

    -- Also attempt cleanup if an operation raised an exception.
    if relay then
        pcall(function()
            relay:close()
        end)
    end

    if not success then
        log("Relay control error: " .. tostring(error_message))

        -- Until shutdown succeeds, consider the relay possibly active.
        DOOR_RELAY_ACTIVE = true

        if CURRENT_DOOR_CONTACT_STATE == "closed"
            and DOOR_STATE ~= "CLOSED_RELAY_ERROR" then
            DOOR_STATE = "CLOSED_RELAY_ERROR"
            log("Door state: CLOSED_RELAY_ERROR - shutdown pending")
        end

        local scheduled, schedule_error =
            RELAY_TIMER:start(1000, 0, function()
                deactivate_door_relay(true)
            end)

        if not scheduled then
            log(
                "Could not schedule relay shutdown retry: "
                .. tostring(schedule_error)
            )
        end

        return false
    end

    RELAY_TIMER:stop()
    return true
end

local function open_access()
    local relay
    local activation_attempted = false

    local success, error_message = pcall(function()
        local open_error
        relay, open_error = io.open(RELAY1_VALUE, "w")

        if not relay then
            error(
                "Could not open relay file for writing: "
                .. tostring(open_error),
                0
            )
        end

        -- Prepare the shutdown before attempting activation.
        RELAY_TIMER:stop()

        local timer_started, timer_error =
            RELAY_TIMER:start(CONFIG.unlock_time_ms, 0, function()
                deactivate_door_relay(true)
            end)
        if not timer_started then
            error("Could not schedule relay shutdown: " ..
                tostring(timer_error), 0)
        end

        -- Until a successful shutdown, treat the relay as possibly active.
        activation_attempted = true
        DOOR_RELAY_ACTIVE = true

        local written, write_error = relay:write("1")

        -- Close even when write() reports a failure.
        local closed, close_error = relay:close()
        relay = nil

        if not written then
            error(
                "Could not write door relay value: "
                .. tostring(write_error),
                0
            )
        end

        if not closed then
            error(
                "Could not close door relay file: "
                .. tostring(close_error),
                0
            )
        end

        log("Relay activated")
    end)

    if relay then
        pcall(function()
            relay:close()
        end)
    end

    if not success then
        log("Relay control error: " .. tostring(error_message))

        if activation_attempted then
            -- A failed operation may still have changed the hardware.
            if deactivate_door_relay(true) then
                RELAY_TIMER:stop()
            end
        end

        return false
    end

    return true
end

-- ------------------------------------------------------------------
-- ALARM RELAY
-- ------------------------------------------------------------------

local function set_alarm_relay(active, simulation)
    if active and not CONFIG.alarm_relay_enabled then
        log("Alarm relay is disabled")
        return false
    end

    -- Test the alarm logic without changing the physical relay.
    if simulation then
        if active then
            log("Alarm relay simulation: would activate relay 2")
        else
            log("Alarm relay simulation: would deactivate relay 2")
        end

        return true
    end

    local relay

    local success, error_message = pcall(function()
        local open_error
        relay, open_error = io.open(RELAY2_VALUE, "w")

        if not relay then
            error(
                "Could not open alarm relay file for writing: "
                .. tostring(open_error),
                0
            )
        end

        -- An activation attempt may change the hardware even if
        -- writing or closing subsequently reports an error.
        if active then
            ALARM_ACTIVE = true
        end

        local written, write_error =
            relay:write(active and "1" or "0")

        local closed, close_error = relay:close()
        relay = nil

        if not written then
            error(
                "Could not write alarm relay value: "
                .. tostring(write_error),
                0
            )
        end

        if not closed then
            error(
                "Could not close alarm relay file: "
                .. tostring(close_error),
                0
            )
        end

        ALARM_ACTIVE = active

        log(
            active
            and "Alarm relay activated"
            or "Alarm relay deactivated"
        )
    end)

    if relay then
        pcall(function()
            relay:close()
        end)
    end

    if not success then
        log("Alarm relay error: " .. tostring(error_message))

        if active then
            ALARM_RETRY_TIMER:stop()
        else
            ALARM_ACTIVE = true

            local scheduled, schedule_error =
                ALARM_RETRY_TIMER:start(1000, 0, function()
                    if CURRENT_DOOR_CONTACT_STATE == "closed" then
                        set_alarm_relay(false, false)
                    end
                end)

            if not scheduled then
                log(
                    "Could not schedule alarm reset retry: "
                    .. tostring(schedule_error)
                )
            end
        end

        return false
    end

    ALARM_RETRY_TIMER:stop()
    return true
end

local send_door_event_to_master

local function start_door_open_timer()
    DOOR_OPEN_TIMER:stop()

    DOOR_OPEN_TIMER:start(CONFIG.door_open_timeout_ms, 0, function()
        if CURRENT_DOOR_CONTACT_STATE ~= "open" then
            return
        end

        DOOR_STATE = "HELD_OPEN"

        log("Door state: HELD_OPEN")
        log("Door held open")

        if CONFIG.role == "master" then
            record_master_event({
                event_type = "door_held_open",
                door = CONFIG.door_number,
                result = "held_open",
                source_device = "door" .. tostring(CONFIG.door_number)
            })
        elseif CONFIG.role == "slave" then
            send_door_event_to_master(
                "door_held_open",
                "held_open"
            )
        end

        if not ALARM_ACTIVE then
            if set_alarm_relay(true, false) then
                ALARM_ACTIVE = true
            end
        end
    end)
end


-- Runs in a separate Lua state.
-- All required settings arrive through settings_json.
local function authorization_network_worker(settings_json)
    local client
    local tls_verified = false

    local ok, result = pcall(function()
        local socket = require("socket")
        local ssl = require("ssl")
        local cjson = require("cjson")

        local settings = cjson.decode(settings_json)

        local function fail(message)
            error(message, 0)
        end

        local body = cjson.encode({
            badge_id = settings.badge_id,
            door = settings.door,
            reader = settings.reader
        })

        local socket_error
        client, socket_error = socket.tcp()

        if not client then
            fail(
                "Could not create TCP socket: "
                .. tostring(socket_error)
            )
        end

        client:settimeout(5)

        local connected, connect_error = client:connect(
            settings.master_address,
            settings.master_port
        )

        if not connected then
            fail(
                "Could not connect to master: "
                .. tostring(connect_error)
            )
        end

        if settings.use_https then
            local context, context_error = ssl.newcontext({
                mode = "client",
                protocol = "tlsv1_2",
                cafile = settings.ca_file,
                verify = "peer",
                options = "all"
            })

            if not context then
                fail(
                    "Could not create TLS client context: "
                    .. tostring(context_error)
                )
            end

            local tls_client, wrap_error = ssl.wrap(
                client,
                context
            )

            if not tls_client then
                fail(
                    "TLS wrap failed: "
                    .. tostring(wrap_error)
                )
            end

            client = tls_client
            client:settimeout(5)

            local handshake_ok, handshake_error =
                client:dohandshake()

            if not handshake_ok then
                fail(
                    "TLS handshake failed: "
                    .. tostring(handshake_error)
                )
            end

            local certificate = client:getpeercertificate()

            if not certificate then
                fail(
                    "TLS certificate verification failed: "
                    .. "no peer certificate"
                )
            end

            local fingerprint = certificate:digest("sha256")

            if not fingerprint
                or fingerprint:lower()
                ~= settings.master_fingerprint:lower() then
                fail(
                    "TLS certificate verification failed: "
                    .. "unexpected master certificate"
                )
            end

            tls_verified = true
        end

        local request =
            "POST /api/v1/access/check HTTP/1.1\r\n"
            .. "Host: "
            .. settings.master_address
            .. ":"
            .. tostring(settings.master_port)
            .. "\r\n"
            .. "X-API-Key: "
            .. settings.api_key
            .. "\r\n"
            .. "Content-Type: application/json\r\n"
            .. "Content-Length: "
            .. tostring(#body)
            .. "\r\n"
            .. "Connection: close\r\n"
            .. "\r\n"
            .. body

        local sent, send_error = client:send(request)

        if not sent or sent ~= #request then
            fail(
                "Send error: "
                .. tostring(send_error or "incomplete request")
            )
        end

        local response, receive_error = client:receive("*a")

        if not response then
            fail(
                "Receive error: "
                .. tostring(receive_error)
            )
        end

        local response_headers, response_body =
            response:match("^(.-)\r\n\r\n(.*)$")

        if not response_headers or not response_body then
            fail("Invalid HTTP response")
        end

        local status_code = tonumber(
            response_headers:match(
                "^HTTP/%d+%.%d+%s+(%d+)%s"
            )
        )

        if status_code ~= 200 then
            fail(
                "Authorization request failed: HTTP "
                .. tostring(status_code)
            )
        end

        local decoded_ok, decoded =
            pcall(cjson.decode, response_body)

        if not decoded_ok or type(decoded) ~= "table" then
            fail("Invalid JSON authorization response")
        end

        if decoded.result == "allow" then
            return true
        end

        if decoded.result == "deny" then
            return false
        end

        fail("Invalid authorization result")
    end)

    -- Also close the connection when an operation fails.
    if client then
        pcall(function()
            client:close()
        end)
    end

    if not ok then
        return false, tls_verified, tostring(result)
    end

    return result == true, tls_verified, ""
end


-- Keep authorization requests in their reading order.
local MAX_AUTHORIZATION_QUEUE = 20
local AUTHORIZATION_MAX_AGE_MS = 5000
local authorization_queue = {}
local authorization_worker = nil
local start_next_authorization

start_next_authorization = function()
    if authorization_worker or #authorization_queue == 0 then
        return
    end

    local job = table.remove(authorization_queue, 1)

    local function finish(authorized, tls_verified, message)
        if authorized == true
            and uv.now() - job.requested_at >= AUTHORIZATION_MAX_AGE_MS then
            authorized = false
            log("Authorization expired: late response rejected")
        end

        if tls_verified then
            log("TLS master certificate verified")
        end

        if message and message ~= "" then
            log(message)
        end

        local callback_ok, callback_error = pcall(
            job.callback,
            authorized == true
        )

        if not callback_ok then
            log(
                "Authorization callback failed: "
                .. tostring(callback_error)
            )
        end

        authorization_worker = nil
        start_next_authorization()
    end

    if uv.now() - job.requested_at >= AUTHORIZATION_MAX_AGE_MS then
        finish(
            false,
            false,
            "Authorization expired while waiting in queue"
        )
        return
    end

    local created, worker_or_error = pcall(
        uv.new_work,
        authorization_network_worker,
        finish
    )

    if not created or not worker_or_error then
        finish(
            false,
            false,
            "Could not create authorization worker: "
            .. tostring(worker_or_error)
        )
        return
    end

    authorization_worker = worker_or_error

    local queue_ok, queued, queue_error = pcall(function()
        return authorization_worker:queue(job.settings_json)
    end)

    if not queue_ok or not queued then
        finish(
            false,
            false,
            "Could not queue authorization request: "
            .. tostring(
                queue_ok and queue_error or queued
            )
        )
    end
end


local function request_authorization(
    badge_id,
    door,
    reader,
    callback
)
    local requested_at = uv.now()

    local encoded_ok, settings_json = pcall(
        cjson.encode,
        {
            badge_id = badge_id,
            door = door,
            reader = reader,
            master_address = CONFIG.master_address,
            master_port = CONFIG.use_https
                and HTTPS_API_PORT
                or CONFIG.master_port,
            api_key = CONFIG.api_key,
            use_https = CONFIG.use_https,
            ca_file = TLS_CA_FILE,
            master_fingerprint = CONFIG.tls_master_cert_sha256
        }
    )

    if not encoded_ok then
        log("Could not prepare authorization request")
        callback(false)
        return
    end

    if #authorization_queue >= MAX_AUTHORIZATION_QUEUE then
        log("Authorization queue full: request rejected")

        local callback_ok, callback_error = pcall(callback, false)

        if not callback_ok then
            log(
                "Authorization callback failed: "
                .. tostring(callback_error)
            )
        end

        return
    end

    table.insert(authorization_queue, {
        settings_json = settings_json,
        callback = callback,
        requested_at = requested_at
    })

    start_next_authorization()
end

-- HTTPS door events must verify the same exact Master certificate pin as
-- badge authorizations. Run the network exchange outside the main Lua loop.
-- This worker runs in a separate Lua state (no captured upvalues).
local function https_door_event_network_worker(settings_json, body)
    local connection
    local ok, result = pcall(function()
        local socket = require("socket")
        local ssl = require("ssl")
        local cjson = require("cjson")
        local settings = cjson.decode(settings_json)

        local tcp, tcp_error = socket.tcp()
        if not tcp then
            error("Could not create door event TCP socket: "
                .. tostring(tcp_error), 0)
        end
        connection = tcp
        tcp:settimeout(3)

        local connected, connect_error = tcp:connect(
            settings.master_address, settings.master_port)
        if not connected then
            error("Could not connect to master for door event: "
                .. tostring(connect_error), 0)
        end

        local context, context_error = ssl.newcontext({
            mode = "client",
            protocol = "tlsv1_2",
            cafile = settings.ca_file,
            verify = "peer",
            options = "all"
        })
        if not context then
            error("Door event TLS context error: "
                .. tostring(context_error), 0)
        end

        local tls_client, wrap_error = ssl.wrap(tcp, context)
        if not tls_client then
            error("Door event TLS wrap failed: "
                .. tostring(wrap_error), 0)
        end
        connection = tls_client
        tls_client:settimeout(3)

        local handshake_ok, handshake_error = tls_client:dohandshake()
        if not handshake_ok then
            error("Door event TLS handshake failed: "
                .. tostring(handshake_error), 0)
        end

        local certificate = tls_client:getpeercertificate()
        if not certificate then
            error("Door event TLS certificate missing", 0)
        end
        local fingerprint = certificate:digest("sha256")
        if not fingerprint or fingerprint:lower()
            ~= settings.master_fingerprint then
            error("Door event TLS unexpected master certificate", 0)
        end

        -- No application data is sent before CA + certificate pin checks.
        local request =
            "POST /api/v1/door/event HTTP/1.1\r\n"
            .. "Host: " .. settings.master_address .. ":"
            .. tostring(settings.master_port) .. "\r\n"
            .. "X-API-Key: " .. settings.api_key .. "\r\n"
            .. "Content-Type: application/json\r\n"
            .. "Content-Length: " .. tostring(#body) .. "\r\n"
            .. "Connection: close\r\n"
            .. "\r\n"
            .. body

        local sent, send_error = tls_client:send(request)
        if not sent or sent ~= #request then
            error("Door event HTTPS send failed: "
                .. tostring(send_error or "incomplete request"), 0)
        end

        local response_line, response_error = tls_client:receive("*l")
        if not response_line then
            error("Door event HTTPS response failed: "
                .. tostring(response_error), 0)
        end
        local status = tonumber(response_line:match(
            "^HTTP/%d+%.%d+%s+(%d%d%d)%s"))
        if not status or status < 200 or status >= 300 then
            error("Door event HTTPS returned HTTP "
                .. tostring(status), 0)
        end
        return true
    end)

    if connection then
        pcall(function() connection:close() end)
    end

    if not ok then
        return false, tostring(result)
    end
    return result == true, ""
end

local pending_https_door_events = 0
local pending_https_door_workers = {}
local MAX_PENDING_HTTPS_DOOR_EVENTS = 8

send_door_event_to_master = function(event_type, result, authorization_source, authorization_reader)
    local state = nil

    -- Backward compatibility with the existing calls that still use
    -- "open" and "closed".
    if event_type == "open" then
        state = "open"
        event_type = "door_open"
        result = result or "open"
    elseif event_type == "closed" then
        state = "closed"
        event_type = "door_closed"
        result = result or "closed"
    elseif event_type == "door_open" then
        state = "open"
        result = result or "open"
    elseif event_type == "door_closed" then
        state = "closed"
        result = result or "closed"
    elseif event_type == "door_forced_open" then
        result = result or "forced_open"
    elseif event_type == "door_held_open" then
        result = result or "held_open"
    end

    local event = {
        door = CONFIG.door_number,
        event_type = event_type,
        result = result,
        timestamp = os.date("!%Y-%m-%dT%H:%M:%SZ")
    }

    if authorization_source ~= nil then
        event.authorization_source = authorization_source
    end

    if authorization_reader ~= nil then
        event.reader = authorization_reader
    end

    -- Keep state for normal open/closed events so that these
    -- events remain compatible with the old API format.
    if state ~= nil then
        event.state = state
    end

    local body = cjson.encode(event)

    if CONFIG.use_https then
        if pending_https_door_events >= MAX_PENDING_HTTPS_DOOR_EVENTS then
            log("Door event HTTPS queue full: event not sent")
            return
        end

        local encoded_ok, settings_json = pcall(cjson.encode, {
            master_address = CONFIG.master_address,
            master_port = HTTPS_API_PORT,
            api_key = CONFIG.api_key,
            ca_file = TLS_CA_FILE,
            master_fingerprint = CONFIG.tls_master_cert_sha256
        })
        if not encoded_ok then
            log("Could not prepare HTTPS door event request")
            return
        end

        local worker
        local created, worker_or_error = pcall(
            uv.new_work,
            https_door_event_network_worker,
            function(delivered, message)
                pending_https_door_workers[worker] = nil
                pending_https_door_events =
                    pending_https_door_events - 1
                if delivered then
                    log("Door event sent to master: "
                        .. event_type
                        .. " | door: " .. tostring(CONFIG.door_number))
                else
                    log("Door event delivery to master failed: "
                        .. event_type .. " | " .. tostring(message))
                end
            end
        )
        if not created or not worker_or_error then
            log("Could not create HTTPS door event worker")
            return
        end

        worker = worker_or_error
        pending_https_door_workers[worker] = true
        pending_https_door_events = pending_https_door_events + 1
        local queued_ok, queued = pcall(function()
            return worker:queue(settings_json, body)
        end)
        if not queued_ok or not queued then
            pending_https_door_workers[worker] = nil
            pending_https_door_events = pending_https_door_events - 1
            log("Could not queue HTTPS door event request")
        end
        return
    end

    -- Preserve the existing curl-based HTTP behaviour for legacy Slaves.
    local protocol = "http://"
    local master_api_port = CONFIG.master_port

    local url =
        protocol
        .. CONFIG.master_address
        .. ":"
        .. tostring(master_api_port)
        .. "/api/v1/door/event"
    local curl_args = {
        "--silent",
        "--show-error",
        "--fail",
        "--connect-timeout", "1",
        "--max-time", "3",
        "--output", "/dev/null",
        "--header", "Content-Type: application/json",
        "--header", "X-API-Key: " .. CONFIG.api_key,
        "--data-binary", "@-"
    }

    table.insert(curl_args, url)
    local stdin_pipe = uv.new_pipe(false)
    local process

    process = uv.spawn("/usr/bin/curl", {
        args = curl_args,

        stdio = { stdin_pipe, nil, nil }
    }, function(exit_code, term_signal)
        process:close()

        if exit_code == 0 then
            log(
                "Door event sent to master: "
                .. event_type
                .. " | door: "
                .. tostring(CONFIG.door_number)
            )
        else
            log(
                "Door event delivery to master failed: "
                .. event_type
            )
        end
    end)

    if not process then
        stdin_pipe:close()
        log("Could not start door event request")
        return
    end

    stdin_pipe:write(body)

    stdin_pipe:shutdown(function()
        stdin_pipe:close()
    end)
end

-- ------------------------------------------------------------------
-- ACCESS DATABASE
-- ------------------------------------------------------------------

local function encode_csv_field(value)
    value = tostring(value)

    if value:find('[,"\r\n]') then
        return '"' .. value:gsub('"', '""') .. '"'
    end

    return value
end

-- Quote badge IDs only; preserve the legacy representation of names.
local function parse_csv_records(text)
    local records, fields, chars = {}, {}, {}
    local quoted, after_quote, started = false, false, false
    local i = 1

    local function finish_field()
        fields[#fields + 1] = table.concat(chars)
        chars = {}
        after_quote = false
    end

    local function finish_record()
        finish_field()
        records[#records + 1] = fields
        fields = {}
        started = false
    end

    while i <= #text do
        local c = text:sub(i, i)

        if quoted then
            if c == '"' then
                if text:sub(i + 1, i + 1) == '"' then
                    chars[#chars + 1] = '"'
                    i = i + 1
                else
                    quoted = false
                    after_quote = true
                end
            else
                chars[#chars + 1] = c
            end
        elseif c == ',' then
            finish_field()
            started = true
        elseif c == '\r' or c == '\n' then
            finish_record()

            if c == '\r'
                and text:sub(i + 1, i + 1) == '\n' then
                i = i + 1
            end
        elseif after_quote then
            return nil, "Unexpected character after closing quote"
        elseif c == '"' and #chars == 0 and #fields == 0 then
            quoted = true
            started = true
        else
            chars[#chars + 1] = c
            started = true
        end

        i = i + 1
    end

    if quoted then
        return nil, "Unterminated quoted CSV field"
    end

    if started or #fields > 0 then
        finish_record()
    end

    return records
end

local function load_access_database()
    local file, open_error = io.open(DATABASE_FILE, "r")

    if not file then
        log(
            "Could not open access database: "
            .. tostring(open_error)
        )
        return nil
    end

    local ok, text, read_error = pcall(file.read, file, "*a")
    local close_ok, closed, close_error = pcall(file.close, file)

    if not ok or not text then
        log(
            "Could not read access database: "
            .. tostring(ok and read_error or text)
        )
        return nil
    end

    if not close_ok or not closed then
        log(
            "Could not close access database: "
            .. tostring(close_ok and close_error or closed)
        )
        return nil
    end

    local records, parse_error = parse_csv_records(text)

    if not records then
        log(
            "Could not parse access database: "
            .. tostring(parse_error)
        )
        return nil
    end

    local database = {}

    for index = 2, #records do
        local fields = records[index]

        if #fields ~= 10 then
            log(
                "Could not parse access database: "
                .. "invalid field count at record "
                .. index
            )
            return nil
        end

        database[fields[1]] = {
            name = fields[2],
            door1 = fields[3],
            door2 = fields[4],
            door3 = fields[5],
            door4 = fields[6],
            door5 = fields[7],
            door6 = fields[8],
            door7 = fields[9],
            door8 = fields[10]
        }
    end

    return database
end

local function save_access_database(database)
    local temp_file_name = DATABASE_FILE .. ".tmp"

    local badge_ids = {}

    for badge_id in pairs(database) do
        badge_ids[#badge_ids + 1] = badge_id
    end

    table.sort(badge_ids)

    -- Preserve the existing name validation.
    for _, badge_id in ipairs(badge_ids) do
        local badge = database[badge_id]
        local name = tostring(badge.name or "")

        if name:find("[,\r\n]") then
            log(
                "Could not save database: invalid character in badge name "
                .. badge_id
            )

            return false
        end
    end

    local file, open_error = io.open(temp_file_name, "w")

    if not file then
        log(
            "Could not open temporary access database for writing: "
            .. tostring(open_error)
        )

        return false
    end

    local write_ok, write_error = pcall(function()
        local function write_checked(text)
            local written, err = file:write(text)

            if not written then
                error(
                    "Could not write temporary access database: "
                    .. tostring(err),
                    0
                )
            end
        end

        write_checked(
            "badge_id,name,door1,door2,door3,door4,door5,door6,door7,door8\n"
        )

        for _, badge_id in ipairs(badge_ids) do
            local badge = database[badge_id]

            write_checked(
                encode_csv_field(badge_id) .. ","
                .. tostring(badge.name or "") .. ","
                .. tostring(badge.door1 or "0") .. ","
                .. tostring(badge.door2 or "0") .. ","
                .. tostring(badge.door3 or "0") .. ","
                .. tostring(badge.door4 or "0") .. ","
                .. tostring(badge.door5 or "0") .. ","
                .. tostring(badge.door6 or "0") .. ","
                .. tostring(badge.door7 or "0") .. ","
                .. tostring(badge.door8 or "0") .. "\n"
            )
        end

        local closed, close_error = file:close()
        file = nil

        if not closed then
            error(
                "Could not close temporary access database: "
                .. tostring(close_error),
                0
            )
        end
    end)

    if not write_ok then
        -- Close the file if writing failed before the normal close.
        if file then
            pcall(function()
                file:close()
            end)
        end

        os.remove(temp_file_name)

        log(
            "Could not save access database: "
            .. tostring(write_error)
        )

        return false
    end

    -- Replace the original only after successful writing and closing.
    local replaced, replace_error =
        os.rename(temp_file_name, DATABASE_FILE)

    if not replaced then
        os.remove(temp_file_name)

        log(
            "Could not replace access database: "
            .. tostring(replace_error)
        )

        return false
    end

    return true
end

local function ensure_access_database()
    local info, stat_error = uv.fs_stat(DATABASE_FILE)

    if info then
        -- The path exists: do not replace it if reading fails.
        local file, open_error = io.open(DATABASE_FILE, "r")

        if not file then
            log(
                "Could not open existing access database: "
                .. tostring(open_error)
            )

            return false
        end

        local closed, close_error = file:close()

        if not closed then
            log(
                "Could not close existing access database: "
                .. tostring(close_error)
            )

            return false
        end

        return true
    end

    -- Create a new database only when the path does not exist.
    if type(stat_error) ~= "string"
        or not stat_error:match("^ENOENT:") then
        log(
            "Could not inspect access database: "
            .. tostring(stat_error)
        )

        return false
    end

    os.execute("mkdir -p /mnt/data/access_control")

    -- Reuse the checked temporary-file save procedure.
    if not save_access_database({}) then
        log("Could not create access database")
        return false
    end

    log("Access database created")
    return true
end

local function learn_badge(database, badge_id)
    if database[badge_id] then
        return true
    end

    database[badge_id] = {
        name = "",
        door1 = "1",
        door2 = "1",
        door3 = "1",
        door4 = "1",
        door5 = "1",
        door6 = "1",
        door7 = "1",
        door8 = "1"
    }

    if not save_access_database(database) then
        database[badge_id] = nil
        log("Could not learn badge: " .. badge_id)
        return false
    end

    log("Badge learned: " .. badge_id)

    return true
end

local function is_authorized(database, badge_id, door)
    local badge = database[badge_id]

    if not badge then
        return false
    end

    local door_field = "door" .. tostring(door)
    local permission = badge[door_field]

    if permission == "1" then
        return true
    end

    return false
end

local function check_badge_access(database, badge_id, door)
    if not database[badge_id] then
        if CONFIG.learning_mode then
            local learned = learn_badge(database, badge_id)

            if not learned then
                return false
            end
        else
            return false
        end
    end

    return is_authorized(database, badge_id, door)
end

local function get_badges_list(database)
    local badges = {}

    if not database then
        return badges
    end

    for badge_id, badge in pairs(database) do
        badges[#badges + 1] = {
            badge_id = badge_id,
            name = badge.name,
            door1 = badge.door1,
            door2 = badge.door2,
            door3 = badge.door3,
            door4 = badge.door4,
            door5 = badge.door5,
            door6 = badge.door6,
            door7 = badge.door7,
            door8 = badge.door8
        }
    end

    return badges
end

local database = nil

if CONFIG.role == "master" then
    if not ensure_access_database() then
        error("Startup failed: could not initialize access database")
    end

    database = load_access_database()

    if not database then
        error("Startup failed: could not load access database")
    end

    log("Access database loaded successfully")
end

-- ------------------------------------------------------------------
-- PRIVATE ADMINISTRATIVE SOCKET
-- ------------------------------------------------------------------

local ADMIN_SOCKET_DIRECTORY = "/var/run/access_control_admin"
local ADMIN_SOCKET_PATH = ADMIN_SOCKET_DIRECTORY .. "/admin.sock"

local function start_admin_server()
    if type(CONFIG.admin_web_origin) ~= "string"
        or CONFIG.admin_web_origin == "" then
        return nil, "administrative origin not configured"
    end

    local unix_available, unix = pcall(require, "socket.unix")

    if not unix_available
        or type(unix) ~= "table"
        or type(unix.stream) ~= "function" then
        return nil, "socket.unix.stream unavailable"
    end

    local required_functions = {
        "fs_stat",
        "fs_lstat",
        "fs_mkdir",
        "fs_chmod",
        "fs_unlink"
    }

    for _, name in ipairs(required_functions) do
        if type(uv[name]) ~= "function" then
            return nil, "required luv function unavailable: " .. name
        end
    end

    local parent, parent_error = uv.fs_stat("/var/run")

    if not parent then
        return nil, parent_error
    end

    if parent.type ~= "directory"
        or parent.uid ~= 0
        or (parent.mode % 32) >= 16
        or (parent.mode % 4) >= 2 then
        return nil, "unsafe administrative socket parent directory"
    end

    local directory, directory_error =
        uv.fs_lstat(ADMIN_SOCKET_DIRECTORY)

    if not directory then
        if type(directory_error) ~= "string"
            or not directory_error:match("^ENOENT:") then
            return nil, directory_error
        end

        local created, create_error =
            uv.fs_mkdir(ADMIN_SOCKET_DIRECTORY, tonumber("700", 8))

        if not created then
            return nil, create_error
        end

        directory, directory_error =
            uv.fs_lstat(ADMIN_SOCKET_DIRECTORY)

        if not directory then
            return nil, directory_error
        end
    end

    if directory.type ~= "directory"
        or directory.uid ~= 0
        or (directory.mode % 512) ~= tonumber("700", 8) then
        return nil, "administrative socket directory must be root-owned 0700"
    end

    local existing, existing_error =
        uv.fs_lstat(ADMIN_SOCKET_PATH)

    if existing then
        if existing.type ~= "socket" or existing.uid ~= 0 then
            return nil, "unexpected object at administrative socket path"
        end

        local probe, probe_error = unix.stream()

        if not probe then
            return nil, probe_error
        end

        local timeout_ok, timeout_error = probe:settimeout(0)

        if not timeout_ok then
            probe:close()
            return nil, timeout_error
        end

        local connected, connect_error =
            probe:connect(ADMIN_SOCKET_PATH)

        probe:close()

        -- Never remove a socket that accepts connections.
        -- Unknown errors also prevent automatic removal.
        if connected or connect_error ~= "connection refused" then
            return nil, "existing administrative socket is active or unverified"
        end

        local current = uv.fs_lstat(ADMIN_SOCKET_PATH)

        if not current
            or current.type ~= "socket"
            or current.uid ~= 0
            or current.dev ~= existing.dev
            or current.ino ~= existing.ino then
            return nil, "administrative socket changed during inspection"
        end

        local removed, remove_error = uv.fs_unlink(ADMIN_SOCKET_PATH)

        if not removed then
            return nil, remove_error
        end
    elseif type(existing_error) ~= "string"
        or not existing_error:match("^ENOENT:") then
        return nil, existing_error
    end

    local server, server_error = unix.stream()

    if not server then
        return nil, server_error
    end

    local function fail(reason)
        server:close()
        return nil, reason
    end

    local timeout_ok, timeout_error = server:settimeout(0)

    if not timeout_ok then
        return fail(timeout_error)
    end

    local bound, bind_error = server:bind(ADMIN_SOCKET_PATH)

    if not bound then
        return fail(bind_error)
    end

    local secured, secure_error =
        uv.fs_chmod(ADMIN_SOCKET_PATH, tonumber("600", 8))

    if not secured then
        return fail(secure_error)
    end

    local socket_info, socket_info_error =
        uv.fs_lstat(ADMIN_SOCKET_PATH)

    if not socket_info then
        return fail(socket_info_error)
    end

    if socket_info.type ~= "socket"
        or socket_info.uid ~= 0
        or (socket_info.mode % 512) ~= tonumber("600", 8) then
        return fail("administrative socket must be root-owned 0600")
    end

    local listening, listen_error = server:listen(8)

    if not listening then
        return fail(listen_error)
    end

    return server
end


local function start_authorization_server()
    local server, error_message =
        socket.bind("*", CONFIG.master_port)

    if not server then
        log(
            "Could not start authorization server: "
            .. tostring(error_message)
        )
        return nil
    end

    server:settimeout(0)

    log(
        "HTTP Authorization API listening on port "
        .. tostring(CONFIG.master_port)
    )

    return server
end

local function start_https_authorization_server()
    local tls_context =
        create_tls_server_context()

    if not tls_context then
        log("Could not create HTTPS authorization server TLS context")
        return nil, nil
    end

    local server, error_message =
        socket.bind("*", HTTPS_API_PORT)

    if not server then
        log(
            "Could not start HTTPS authorization server: "
            .. tostring(error_message)
        )

        return nil, nil
    end

    server:settimeout(0)

    log(
        "HTTPS Authorization API listening on port "
        .. tostring(HTTPS_API_PORT)
    )

    return server, tls_context
end

local function receive_authorization_data(client, pattern)
    local partial = ""

    while true do
        local data, receive_error, received =
            client:receive(pattern, partial)

        if data then
            if pattern == "*l" and #data > MAX_HTTP_LINE_BYTES then
                error("HTTP line exceeds size limit")
            end

            return data
        end

        if receive_error == "timeout"
            or receive_error == "wantread"
            or receive_error == "wantwrite" then
            partial = received or partial

            if pattern == "*l" and #partial > MAX_HTTP_LINE_BYTES then
                error("Partial HTTP line exceeds size limit")
            end

            local next_event = "r"

            if receive_error == "wantwrite" then
                next_event = "w"
            end

            coroutine.yield(next_event)
        else
            return nil, receive_error
        end
    end
end

local function send_authorization_data(client, data)
    local next_byte = 1

    while next_byte <= #data do
        local sent, send_error, last_sent =
            client:send(data, next_byte)

        if sent then
            next_byte = sent + 1
        elseif send_error == "timeout"
            or send_error == "wantread"
            or send_error == "wantwrite" then
            if last_sent then
                next_byte = last_sent + 1
            end

            if next_byte <= #data then
                local next_event = "w"

                if send_error == "wantread" then
                    next_event = "r"
                end

                coroutine.yield(next_event)
            end
        else
            error(
                "HTTP response send failed: "
                .. tostring(send_error)
            )
        end
    end

    return true
end

-- ------------------------------------------------------------------
-- ADMINISTRATIVE REQUEST VALIDATION
-- ------------------------------------------------------------------

local ADMIN_ALLOWED_ROUTES = {
    ["/api/v1/badges"] = "GET",
    ["/api/v1/badges/download"] = "GET",
    ["/api/v1/log"] = "GET",
    ["/api/v1/log/download"] = "GET",
    ["/api/v1/badges/update"] = "POST",
    ["/api/v1/badges/delete"] = "POST"
}

local function validate_admin_request(
    method, path, headers, expected_origin
)
    if type(expected_origin) ~= "string"
        or expected_origin == "" then
        return false, "503 Service Unavailable",
            "administrative origin not configured"
    end

    local scheme, authority =
        expected_origin:match("^(https?)://([^/%s?#]+)$")

    if not scheme or authority:find("@", 1, true) then
        return false, "503 Service Unavailable",
            "invalid administrative origin configuration"
    end

    local allowed_method = ADMIN_ALLOWED_ROUTES[path]

    if not allowed_method then
        return false, "404 Not Found", "not found"
    end

    if method ~= allowed_method then
        return false, "405 Method Not Allowed",
            "method not allowed"
    end

    local host = headers["host"]

    if type(host) ~= "string"
        or host:lower() ~= authority:lower() then
        return false, "403 Forbidden", "request origin rejected"
    end

    -- The shared API key must not come from the browser.
    if headers["x-api-key"] ~= nil then
        return false, "400 Bad Request",
            "api key not accepted on administrative interface"
    end

    local origin = headers["origin"]

    -- GET requests may omit Origin.
    -- When present, it must match the configured origin.
    if origin ~= nil and origin ~= expected_origin then
        return false, "403 Forbidden", "request origin rejected"
    end

    local fetch_site = headers["sec-fetch-site"]

    if fetch_site ~= nil
        and fetch_site ~= "same-origin"
        and fetch_site ~= "none" then
        return false, "403 Forbidden", "request origin rejected"
    end

    if method == "POST" then
        if origin ~= expected_origin then
            return false, "403 Forbidden", "request origin rejected"
        end

        if headers["x-access-control-ui"] ~= "1" then
            return false, "403 Forbidden",
                "administrative request header required"
        end

        local content_type = headers["content-type"]
        local media_type = nil

        if type(content_type) == "string" then
            media_type =
                content_type:lower():match("^%s*([^;%s]+)")
        end

        if media_type ~= "application/json" then
            return false, "415 Unsupported Media Type",
                "application/json required"
        end
    end

    return true
end


local function handle_authorization_client(client, admin_origin)
    local request_line = receive_authorization_data(client, "*l")

    if not request_line then
        return
    end

    local function reject_bad_headers()
        local error_body = '{"error":"invalid request headers"}'

        local error_response =
            "HTTP/1.1 400 Bad Request\r\n" ..
            "Content-Type: application/json\r\n" ..
            "Cache-Control: no-store\r\n" ..
            "Content-Length: " .. #error_body .. "\r\n" ..
            "Connection: close\r\n" ..
            "\r\n" ..
            error_body

        send_authorization_data(client, error_response)
    end

    local headers = {}
    local header_bytes = 0

    local single_value_headers = {
        ["x-api-key"] = true,
        ["content-length"] = true,
        ["host"] = true,
        ["content-type"] = true,
        ["origin"] = true,
        ["referer"] = true,
        ["authorization"] = true,
        ["x-access-control-ui"] = true,
        ["sec-fetch-site"] = true
    }

    while true do
        local line = receive_authorization_data(client, "*l")

        if not line then
            return
        end

        header_bytes = header_bytes + #line + 2

        if header_bytes > MAX_HTTP_HEADER_BYTES then
            reject_bad_headers()
            return
        end

        if line == "" then
            break
        end

        local name, value =
            line:match("^([^:%s]+):[ \t]*(.-)[ \t]*$")

        if not name
            or name:find("[^!#$%%&'*+%.%^_`|~%w%-]")
            or value:find("[%z\1-\8\10-\31\127]") then
            reject_bad_headers()
            return
        end

        name = name:lower()

        if name == "transfer-encoding" then
            reject_bad_headers()
            return
        end

        if single_value_headers[name]
            and headers[name] ~= nil then
            reject_bad_headers()
            return
        end

        headers[name] = value
    end

    local method, path, http_version =
        request_line:match("^(%S+)%s+(%S+)%s+(%S+)$")

    -- Private gateway health check. The lighttpd rule only proxies this
    -- path for connections from 127.0.0.1, and it cannot access data.
    if admin_origin ~= nil and method == "GET" and type(path) == "string" then
        local challenge = path:match("^/__access_control_probe_v204%?c=(%x+)$")
        if challenge and #challenge == 32 and
            challenge:match("^[0-9a-f]+$") then
            local body = "ACCESS_CONTROL_PROBE_V204:" .. challenge
            send_authorization_data(client,
                "HTTP/1.1 200 OK\r\n" ..
                "Content-Type: text/plain\r\n" ..
                "Cache-Control: no-store\r\n" ..
                "Content-Length: " .. #body .. "\r\n" ..
                "Connection: close\r\n\r\n" .. body)
            return
        end
    end
    if admin_origin ~= nil and not ADMIN_PROXY_READY then
        local body = '{"error":"administration unavailable"}'
        send_authorization_data(client,
            "HTTP/1.1 503 Service Unavailable\r\n" ..
            "Content-Type: application/json\r\n" ..
            "Cache-Control: no-store\r\n" ..
            "Content-Length: " .. #body .. "\r\n" ..
            "Connection: close\r\n\r\n" .. body)
        return
    end

    local api_key = headers["x-api-key"]

    if admin_origin ~= nil then
        local allowed, rejection_status, rejection_message =
            validate_admin_request(
                method,
                path,
                headers,
                admin_origin
            )

        if not allowed then
            local error_body = cjson.encode({
                error = rejection_message
            })

            local allow_header = ""

            if rejection_status == "405 Method Not Allowed" then
                local allowed_method = ADMIN_ALLOWED_ROUTES[path]

                if allowed_method then
                    allow_header =
                        "Allow: " .. allowed_method .. "\r\n"
                end
            end

            local error_response =
                "HTTP/1.1 " .. rejection_status .. "\r\n" ..
                "Content-Type: application/json\r\n" ..
                "Cache-Control: no-store\r\n" ..
                allow_header ..
                "Content-Length: " .. #error_body .. "\r\n" ..
                "Connection: close\r\n" ..
                "\r\n" ..
                error_body

            send_authorization_data(client, error_response)
            return
        end

        -- Only the private administrative handler supplies this context.
        -- The browser never receives or supplies the shared API key.
        api_key = CONFIG.api_key
    end

    local configured_key_valid =
        type(CONFIG.api_key) == "string"
        and CONFIG.api_key:match("%S") ~= nil
        and CONFIG.api_key ~= "example-secret-key"

    if not configured_key_valid
        or type(api_key) ~= "string"
        or api_key ~= CONFIG.api_key then
        local error_body =
        '{"error":"invalid api key"}'

        local error_response =
            "HTTP/1.1 401 Unauthorized\r\n" ..
            'WWW-Authenticate: ApiKey realm="Access Control"\r\n' ..
            "Content-Type: application/json\r\n" ..
            "Cache-Control: no-store\r\n" ..
            "Content-Length: " .. #error_body .. "\r\n" ..
            "Connection: close\r\n" ..
            "\r\n" ..
            error_body

        send_authorization_data(client, error_response)
        return
    end


    local content_length = 0
    local length_header = headers["content-length"]

    if length_header then
        -- Remove espaços nas extremidades do valor.
        length_header = length_header:match("^%s*(.-)%s*$")

        -- Content-Length deve conter apenas dígitos decimais.
        local parsed_length = nil

        if length_header:match("^%d+$") then
            parsed_length = tonumber(length_header)
        end

        if not parsed_length
            or parsed_length == math.huge
            or parsed_length % 1 ~= 0 then
            local error_body =
            '{"error":"invalid content-length"}'

            local error_response =
                "HTTP/1.1 400 Bad Request\r\n" ..
                "Content-Type: application/json\r\n" ..
                "Content-Length: " .. #error_body .. "\r\n" ..
                "Connection: close\r\n" ..
                "\r\n" ..
                error_body

            send_authorization_data(client, error_response)
            return
        end

        content_length = parsed_length
    end

    if content_length > MAX_HTTP_BODY_BYTES then
        local error_body =
        '{"error":"request body too large"}'

        local error_response =
            "HTTP/1.1 413 Payload Too Large\r\n" ..
            "Content-Type: application/json\r\n" ..
            "Content-Length: " .. #error_body .. "\r\n" ..
            "Connection: close\r\n" ..
            "\r\n" ..
            error_body

        send_authorization_data(client, error_response)
        return
    end

    local body = ""

    if content_length > 0 then
        local received_body =
            receive_authorization_data(client, content_length)

        if not received_body then
            return
        end

        body = received_body
    end

    local request_data = nil

    if body ~= "" then
        local ok, decoded =
            pcall(cjson.decode, body)

        if ok and type(decoded) == "table" then
            request_data = decoded
        end
    end

    local badge_id
    local door
    local reader

    if request_data then
        badge_id = request_data.badge_id
        door = request_data.door
        reader = request_data.reader
    end

    local status
    local response_body
    local response_content_type = "application/json"
    local response_disposition = ""

    if method == "OPTIONS" then
        status = "204 No Content"
        response_body = ""
    elseif method == "GET"
        and path == "/api/v1/badges/download" then
        local file = io.open(DATABASE_FILE, "rb")

        if not file then
            status = "500 Internal Server Error"

            response_body = cjson.encode({
                error = "could not open access database"
            })
        else
            local csv_content, read_error = file:read("*a")
            file:close()

            if csv_content == nil then
                status = "500 Internal Server Error"

                response_body = cjson.encode({
                    error = "could not read access database"
                })

                log(
                    "Access database download failed: "
                    .. tostring(read_error)
                )
            else
                response_body = csv_content
                status = "200 OK"
                response_content_type = "text/csv"
                response_disposition =
                'Content-Disposition: attachment; filename="access.csv"\r\n'
            end
        end
    elseif method == "GET"
        and path == "/api/v1/badges" then
        status = "200 OK"

        local badges = get_badges_list(database)

        if #badges == 0 then
            response_body = "[]"
        else
            response_body = cjson.encode(badges)
        end
    elseif method == "GET"
        and path == "/api/v1/log" then
        status = "200 OK"

        if #MASTER_EVENTS == 0 then
            response_body = "[]"
        else
            response_body = cjson.encode(MASTER_EVENTS)
        end
    elseif method == "GET"
        and path == "/api/v1/log/download" then
        status = "200 OK"

        response_body = get_master_log_csv()

        response_content_type = "text/csv"

        response_disposition =
        'Content-Disposition: attachment; filename="master_log.csv"\r\n'
    elseif method == "POST"
        and path == "/api/v1/badges/update" then
        if not request_data then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid json"
            })
        else
            local update_badge_id =
                tostring(request_data.badge_id or "")

            local update_name =
                tostring(request_data.name or "")

            local door1 =
                tostring(request_data.door1 or "")

            local door2 =
                tostring(request_data.door2 or "")

            local door3 =
                tostring(request_data.door3 or "")

            local door4 =
                tostring(request_data.door4 or "")

            local door5 =
                tostring(request_data.door5 or "")

            local door6 =
                tostring(request_data.door6 or "")

            local door7 =
                tostring(request_data.door7 or "")

            local door8 =
                tostring(request_data.door8 or "")

            local valid_permissions =
                (door1 == "0" or door1 == "1")
                and (door2 == "0" or door2 == "1")
                and (door3 == "0" or door3 == "1")
                and (door4 == "0" or door4 == "1")
                and (door5 == "0" or door5 == "1")
                and (door6 == "0" or door6 == "1")
                and (door7 == "0" or door7 == "1")
                and (door8 == "0" or door8 == "1")

            if not database then
                status = "500 Internal Server Error"

                response_body = cjson.encode({
                    error = "database unavailable"
                })
            elseif not database[update_badge_id] then
                status = "404 Not Found"

                response_body = cjson.encode({
                    error = "badge not found"
                })
            elseif update_name:find("[,\r\n]") then
                status = "400 Bad Request"

                response_body = cjson.encode({
                    error = "name cannot contain commas or line breaks"
                })
            elseif not valid_permissions then
                status = "400 Bad Request"

                response_body = cjson.encode({
                    error = "invalid door permissions"
                })
            else
                local old_badge =
                    database[update_badge_id]

                database[update_badge_id] = {
                    name = update_name,
                    door1 = door1,
                    door2 = door2,
                    door3 = door3,
                    door4 = door4,
                    door5 = door5,
                    door6 = door6,
                    door7 = door7,
                    door8 = door8
                }

                if save_access_database(database) then
                    status = "200 OK"

                    response_body = cjson.encode({
                        result = "saved"
                    })

                    log(
                        "Badge updated: "
                        .. update_badge_id
                    )
                else
                    database[update_badge_id] =
                        old_badge

                    status = "500 Internal Server Error"

                    response_body = cjson.encode({
                        error = "could not save database"
                    })
                end
            end
        end
    elseif method == "POST"
        and path == "/api/v1/badges/delete" then
        if not request_data then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid json"
            })
        else
            local delete_badge_id =
                tostring(request_data.badge_id or "")

            if not database then
                status = "500 Internal Server Error"

                response_body = cjson.encode({
                    error = "database unavailable"
                })
            elseif delete_badge_id == ""
                or not database[delete_badge_id] then
                status = "404 Not Found"

                response_body = cjson.encode({
                    error = "badge not found"
                })
            else
                local deleted_badge =
                    database[delete_badge_id]

                database[delete_badge_id] = nil

                if save_access_database(database) then
                    status = "200 OK"

                    response_body = cjson.encode({
                        result = "deleted"
                    })

                    log(
                        "Badge deleted: "
                        .. delete_badge_id
                    )
                else
                    database[delete_badge_id] =
                        deleted_badge

                    status = "500 Internal Server Error"

                    response_body = cjson.encode({
                        error = "could not save database"
                    })
                end
            end
        end
    elseif method == "POST"
        and path == "/api/v1/door/event" then
        if not request_data then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid json"
            })
        else
            local event_door = tonumber(request_data.door)
            local state = tostring(request_data.state or "")
            local event_type = tostring(request_data.event_type or "")

            local authorization_source = request_data.authorization_source

            if authorization_source ~= nil then
                authorization_source = tostring(authorization_source)
            end

            local authorization_reader = nil
            local invalid_reader = false

            if request_data.reader ~= nil then
                if type(request_data.reader) ~= "number" then
                    invalid_reader = true
                else
                    authorization_reader = request_data.reader

                    if authorization_reader % 1 ~= 0
                        or (authorization_reader ~= 1
                            and authorization_reader ~= 2) then
                        invalid_reader = true
                    end
                end
            end

            -- Backward compatibility with the old format:
            -- { door = X, state = "open"/"closed" }
            if event_type == "" then
                if state == "open" then
                    event_type = "door_open"
                elseif state == "closed" then
                    event_type = "door_closed"
                end
            end

            local valid_event_type =
                event_type == "door_open"
                or event_type == "door_closed"
                or event_type == "door_forced_open"
                or event_type == "door_held_open"

            if not event_door
                or event_door % 1 ~= 0
                or event_door < 1
                or event_door > 8 then
                status = "400 Bad Request"

                response_body = cjson.encode({
                    error = "invalid door"
                })
            elseif invalid_reader then
                status = "400 Bad Request"

                response_body = cjson.encode({
                    error = "invalid reader"
                })
            elseif not valid_event_type then
                status = "400 Bad Request"

                response_body = cjson.encode({
                    error = "invalid event type"
                })
            else
                local result = tostring(request_data.result or "")

                if result == "" then
                    if event_type == "door_open" then
                        result = "open"
                    elseif event_type == "door_closed" then
                        result = "closed"
                    elseif event_type == "door_forced_open" then
                        result = "forced_open"
                    elseif event_type == "door_held_open" then
                        result = "held_open"
                    end
                end

                log(
                    "Remote door event: "
                    .. event_type
                    .. " - door "
                    .. tostring(event_door)
                )

                record_master_event({
                    event_type = event_type,
                    door = event_door,
                    reader = authorization_reader,
                    authorization_source = authorization_source,
                    result = result,
                    source_device = "door" .. tostring(event_door)
                })

                status = "200 OK"

                response_body = cjson.encode({
                    result = "received"
                })
            end
        end
    elseif method == "POST"
        and path == "/api/v1/access/check" then
        if not request_data then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid json"
            })
        elseif badge_id == nil
            or door == nil
            or reader == nil then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "missing required fields"
            })
        elseif type(badge_id) ~= "string"
            or badge_id == "" then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid badge id"
            })
        elseif type(door) ~= "number"
            or door % 1 ~= 0
            or door < 1
            or door > 8 then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid door"
            })
        elseif type(reader) ~= "number"
            or reader % 1 ~= 0
            or (reader ~= 1 and reader ~= 2) then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid reader"
            })
        else
            status = "200 OK"

            local authorized = false

            if database then
                authorized =
                    check_badge_access(
                        database,
                        badge_id,
                        door
                    )
            end

            if authorized then
                log(
                    "Remote access: ALLOW - badge "
                    .. tostring(badge_id)
                    .. ", door "
                    .. tostring(door)
                    .. ", reader "
                    .. tostring(reader)
                )

                record_master_event({
                    event_type = "access_allowed",
                    door = door,
                    reader = reader,
                    badge_id = tostring(badge_id),
                    name = database
                        and database[tostring(badge_id)]
                        and database[tostring(badge_id)].name
                        or "",
                    result = "allow",
                    source_device = "door" .. tostring(door)
                })

                response_body = cjson.encode({
                    result = "allow"
                })
            else
                log(
                    "Remote access: DENY - badge "
                    .. tostring(badge_id)
                    .. ", door "
                    .. tostring(door)
                    .. ", reader "
                    .. tostring(reader)
                )

                record_master_event({
                    event_type = "access_denied",
                    door = door,
                    reader = reader,
                    badge_id = tostring(badge_id),
                    name = database
                        and database[tostring(badge_id)]
                        and database[tostring(badge_id)].name
                        or "",
                    result = "deny",
                    source_device = "door" .. tostring(door)
                })

                response_body = cjson.encode({
                    result = "deny"
                })
            end
        end
    else
        status = "404 Not Found"

        response_body = cjson.encode({
            error = "not found"
        })
    end

    local response =
        "HTTP/1.1 " .. status .. "\r\n" ..
        "Content-Type: " .. response_content_type .. "\r\n" ..
        response_disposition ..
        "Content-Length: " .. #response_body .. "\r\n" ..
        "Connection: close\r\n" ..
        "\r\n" ..
        response_body

    send_authorization_data(client, response)
end

local function handle_admin_client(client)
    local expected_origin = CONFIG.admin_web_origin

    if type(expected_origin) ~= "string" then
        expected_origin = ""
    end

    handle_authorization_client(client, expected_origin)
end


local function start_authorization_client(client, tls_context, request_handler)
    request_handler = request_handler or handle_authorization_client

    local poller, poll_error = uv.new_poll(client:getfd())

    if not poller then
        log("Could not monitor HTTP client: " .. tostring(poll_error))
        client:close()
        return
    end

    local timer, timer_error = uv.new_timer()

    if not timer then
        log("Could not create HTTP timer: " .. tostring(timer_error))
        poller:close()
        client:close()
        return
    end

    local closed = false

    local function close_connection(reason)
        if closed then
            return
        end

        closed = true

        poller:stop()
        poller:close()
        timer:stop()
        timer:close()
        client:close()

        if reason then
            log("HTTP connection closed: " .. tostring(reason))
        end
    end

    local worker = coroutine.create(function()
        assert(client:settimeout(0))

        if tls_context then
            local tls_client, wrap_error =
                ssl.wrap(client, tls_context)

            if not tls_client then
                error("TLS wrap failed: " .. tostring(wrap_error))
            end

            client = tls_client
            assert(client:settimeout(0))

            while true do
                local handshake_ok, handshake_error =
                    client:dohandshake()

                if handshake_ok then
                    break
                end

                if handshake_error == "wantread" then
                    coroutine.yield("r")
                elseif handshake_error == "wantwrite" then
                    coroutine.yield("w")
                elseif handshake_error == "timeout" then
                    local next_event = "r"

                    if client:want() == "write" then
                        next_event = "w"
                    end

                    coroutine.yield(next_event)
                else
                    error(
                        "TLS handshake failed: "
                        .. tostring(handshake_error)
                    )
                end
            end
        end

        request_handler(client)
    end)

    local resume_connection

    resume_connection = function(poll_failure)
        if closed then
            return
        end

        if poll_failure then
            close_connection(poll_failure)
            return
        end

        local ok, next_event = coroutine.resume(worker)

        if not ok then
            close_connection(next_event)
        elseif coroutine.status(worker) == "dead" then
            close_connection()
        elseif next_event == "r" or next_event == "w" then
            local started, start_error =
                poller:start(next_event, resume_connection)

            if not started then
                close_connection(start_error)
            end
        else
            close_connection("invalid coroutine event")
        end
    end

    local started, start_error = timer:start(5000, 0, function()
        close_connection("request deadline exceeded")
    end)

    if not started then
        close_connection(start_error)
        return
    end

    resume_connection()
end

-- ------------------------------------------------------------------
-- FRAME PROCESSING
-- ------------------------------------------------------------------

local function reader_allowed_for_door_mode(reader)
    if CONFIG.door_mode == "single_sided" then
        return reader == 1
    end

    if CONFIG.door_mode == "secured_both_sides" then
        return reader == 1 or reader == 2
    end

    return false
end

local function process(buf, reader)
    if not reader_allowed_for_door_mode(reader) then
        log(
            "Reader "
            .. tostring(reader)
            .. " ignored for door mode "
            .. tostring(CONFIG.door_mode)
        )
        return
    end

    if #buf < 2 then
        log("invalid frame")
        return
    end

    local bit_count = buf[1]
    local data = {}

    for i = 2, #buf do
        data[#data + 1] = buf[i]
    end

    local expected_data_bytes = math.floor((bit_count + 7) / 8)

    if #data ~= expected_data_bytes then
        log(
            string.format(
                "length mismatch: bits=%d expected=%d got=%d",
                bit_count,
                expected_data_bytes,
                #data
            )
        )
        return
    end

    local card_number, decode_error =
        extract_card_number(data, bit_count)

    if card_number == nil then
        log(
            "Reader " .. tostring(reader)
            .. " - frame rejected: " .. tostring(decode_error)
        )
        return
    end

    local badge_id = string.format("%010d", card_number)

    log("Reader " .. reader .. " - Badge ID: " .. badge_id)

    if CONFIG.role == "slave" then
        local door = CONFIG.door_number

        request_authorization(
            badge_id,
            door,
            reader,
            function(authorized)
                if authorized then
                    log("Access: ALLOW")
                    start_authorization_window(
                        "reader" .. tostring(reader)
                    )
                    open_access()
                else
                    log("Access: DENY")
                end
            end
        )
    elseif CONFIG.role == "master" then
        local door = CONFIG.door_number

        if not database then
            log("Access: DENY - database unavailable")
            return
        end

        local authorized = check_badge_access(database, badge_id, door)

        if authorized then
            log("Access: ALLOW")

            record_master_event({
                event_type = "access_allowed",
                door = door,
                reader = reader,
                badge_id = badge_id,
                name = database[badge_id]
                    and database[badge_id].name
                    or "",
                result = "allow",
                source_device = "door" .. tostring(door)
            })

            start_authorization_window("reader" .. tostring(reader))
            open_access()
        else
            log("Access: DENY")

            record_master_event({
                event_type = "access_denied",
                door = door,
                reader = reader,
                badge_id = badge_id,
                name = database[badge_id]
                    and database[badge_id].name
                    or "",
                result = "deny",
                source_device = "door" .. tostring(door)
            })
        end
    end
end


-- ------------------------------------------------------------------
-- GPIO INPUT CONFIGURATION VALIDATION
-- ------------------------------------------------------------------

if CONFIG.door_contact_enabled
    and CONFIG.request_to_exit_enabled
    and tonumber(CONFIG.door_contact_input)
    == tonumber(CONFIG.request_to_exit_input) then
    error(
        "Invalid configuration: door contact and REX "
        .. "cannot use the same GPIO input",
        0
    )
end



-- ------------------------------------------------------------------
-- DOOR CONTACT
-- ------------------------------------------------------------------

local DOOR_CONTACT_VALUE =
    "/dev/gpio/in"
    .. tostring(CONFIG.door_contact_input)
    .. "/value"

local function read_door_contact()
    local file, err = io.open(DOOR_CONTACT_VALUE, "r")

    if not file then
        return nil, err
    end

    local contents = file:read("*a")
    file:close()

    local value = contents and contents:match("^%s*([01])%s*$")

    if not value then
        return nil, "Invalid door contact value"
    end

    return value
end

-- ------------------------------------------------------------------
-- REQUEST TO EXIT
-- ------------------------------------------------------------------

local REQUEST_TO_EXIT_VALUE =
    "/dev/gpio/in"
    .. tostring(CONFIG.request_to_exit_input)
    .. "/value"

local function read_request_to_exit()
    local file, err = io.open(REQUEST_TO_EXIT_VALUE, "r")

    if not file then
        return nil, err
    end

    local contents = file:read("*a")
    file:close()

    local value =
        contents
        and contents:match("^%s*([01])%s*$")

    if not value then
        return nil, "Invalid request-to-exit value"
    end

    return value
end

local function start_wiegand_reader(device_path, reader_number)
    local fd, open_error = uv.fs_open(device_path, "r", 0)

    if not fd then
        log(
            "Could not open "
            .. device_path
            .. ": "
            .. tostring(open_error)
        )
        return nil
    end

    local poller = assert(uv.new_poll(fd))

    poller:start("r", function(err, events)
        if err then
            log(
                "Reader "
                .. reader_number
                .. " poll error: "
                .. tostring(err)
            )
            return
        end

        if events and events:find("r", 1, true) then
            local data, read_error = uv.fs_read(fd, 9, -1)

            if not data then
                if read_error
                    and not tostring(read_error):find("EAGAIN", 1, true) then
                    log(
                        "Reader "
                        .. reader_number
                        .. " read error: "
                        .. tostring(read_error)
                    )
                end
                return
            end

            if #data == 0 then
                return
            end

            local buf = {}

            for i = 1, #data do
                buf[i] = string.byte(data, i)
            end

            process(buf, reader_number)
        end
    end)

    log(
        "Monitoring "
        .. device_path
        .. " (Reader "
        .. reader_number
        .. ")"
    )

    return {
        fd = fd,
        poller = poller
    }
end

-- ------------------------------------------------------------------
-- MAIN LOOP
-- ------------------------------------------------------------------

local function main()
    local controls_local_door =
        CONFIG.role == "slave"
        or CONFIG.reader1_enabled
        or CONFIG.reader2_enabled
        or CONFIG.door_contact_enabled
        or CONFIG.request_to_exit_enabled

    if controls_local_door then
        if not deactivate_door_relay(true) then
            error("Startup failed: could not deactivate door relay")
        end

        local alarm_relay, err = io.open(RELAY2_VALUE, "r")

        if not alarm_relay then
            error("Startup failed: could not read alarm relay: "
                .. tostring(err))
        end

        local alarm_value = alarm_relay:read("*l")
        alarm_relay:close()

        if alarm_value ~= "0" and alarm_value ~= "1" then
            error("Startup failed: invalid alarm relay state")
        end

        ALARM_ACTIVE = alarm_value == "1"

        if ALARM_ACTIVE then
            log("Alarm relay active at startup")
        end
    end


    local wiegand_readers = {}

    log("Configured role: " .. tostring(CONFIG.role) .. ", door: " .. tostring(CONFIG.door_number))

    local authorization_server = nil
    local https_authorization_server = nil
    local https_tls_context = nil
    local admin_server = nil

    if CONFIG.role == "master" then
        authorization_server =
            start_authorization_server()

        if not authorization_server then
            log("Failed to start HTTP authorization API")
        end

        local admin_start_ok, admin_result, admin_error =
            pcall(start_admin_server)

        if not admin_start_ok then
            log(
                "Administrative gateway startup error: "
                .. tostring(admin_result)
            )
        elseif not admin_result then
            log(
                "Administrative gateway unavailable: "
                .. tostring(admin_error)
            )
        else
            admin_server = admin_result
        end
    end

    local authorization_poller = nil

    if authorization_server then
        local server_fd = authorization_server:getfd()

        authorization_poller =
            assert(uv.new_poll(server_fd))

        authorization_poller:start(
            "r",
            function(err, events)
                if err then
                    log(
                        "Authorization server poll error: "
                        .. tostring(err)
                    )
                    return
                end

                if events
                    and events:find("r", 1, true) then
                    local client =
                        authorization_server:accept()

                    if client then
                        start_authorization_client(client)
                    end
                end
            end
        )
    end

    local https_authorization_poller = nil
    local function start_master_https_listener()
        https_authorization_server,
        https_tls_context = start_https_authorization_server()
        if not https_authorization_server then
            log("Failed to start HTTPS authorization API")
            return
        end

        local https_server_fd =
            https_authorization_server:getfd()

        local poller, poll_error = uv.new_poll(https_server_fd)
        if not poller then
            log("HTTPS poller unavailable: " .. tostring(poll_error))
            https_authorization_server:close()
            https_authorization_server = nil
            return
        end
        https_authorization_poller = poller

        local poll_started, poll_start_error = https_authorization_poller:start(
            "r",
            function(err, events)
                if err then
                    log(
                        "HTTPS authorization server poll error: "
                        .. tostring(err)
                    )
                    return
                end

                if events
                    and events:find("r", 1, true) then
                    local client =
                        https_authorization_server:accept()

                    if client then
                        start_authorization_client(
                            client,
                            https_tls_context
                        )
                    end
                end
            end
        )
        if not poll_started then
            log("HTTPS poller start failed: " .. tostring(poll_start_error))
            https_authorization_poller:close()
            https_authorization_poller = nil
            https_authorization_server:close()
            https_authorization_server = nil
        end
    end

    local admin_poller = nil

    if admin_server then
        local poll_error

        admin_poller, poll_error =
            uv.new_poll(admin_server:getfd())

        if not admin_poller then
            log(
                "Could not create administrative socket poller: "
                .. tostring(poll_error)
            )

            admin_server:close()
            admin_server = nil
        else
            local poll_started, start_error =
                admin_poller:start(
                    "r",
                    function(err, events)
                        if err then
                            log(
                                "Administrative socket poll error: "
                                .. tostring(err)
                            )
                            return
                        end

                        if events
                            and events:find("r", 1, true) then
                            local client = admin_server:accept()

                            if client then
                                start_authorization_client(
                                    client,
                                    nil,
                                    handle_admin_client
                                )
                            end
                        end
                    end
                )

            if not poll_started then
                log(
                    "Could not monitor administrative socket: "
                    .. tostring(start_error)
                )

                admin_poller:close()
                admin_poller = nil
                admin_server:close()
                admin_server = nil
            else
                log(
                    "Administrative gateway listening on "
                    .. ADMIN_SOCKET_PATH
                )
            end
        end
    end


    if CONFIG.reader1_enabled then
        local reader1 = start_wiegand_reader("/dev/wiegand0", 1)

        if reader1 then
            wiegand_readers[#wiegand_readers + 1] = reader1
        end
    end

    if CONFIG.reader2_enabled then
        local reader2 = start_wiegand_reader("/dev/wiegand1", 2)

        if reader2 then
            wiegand_readers[#wiegand_readers + 1] = reader2
        end
    end

    -- --------------------------------------------------------------
    -- DOOR CONTACT MONITORING
    -- --------------------------------------------------------------

    if CONFIG.door_contact_enabled then
        local door_contact_timer = uv.new_timer()

        local last_state = nil
        local candidate_state = nil
        local consecutive_reads = 0
        local read_error_reported = false

        door_contact_timer:start(0, 100, function()
            local value, err = read_door_contact()

            if not value then
                if not read_error_reported then
                    log("Door contact read error: " .. tostring(err))
                    read_error_reported = true
                end

                return
            end

            read_error_reported = false

            local open_value =
                CONFIG.door_contact_active_state == "closed"
                and "0"
                or "1"

            local current_state =
                value == open_value and "open" or "closed"

            -- First reading: establish the initial state.
            if last_state == nil then
                last_state = current_state
                candidate_state = current_state
                CURRENT_DOOR_CONTACT_STATE = current_state

                if current_state == "closed" then
                    if ALARM_ACTIVE then
                        if set_alarm_relay(false, false) then
                            ALARM_ACTIVE = false
                            log("Alarm reset: door closed at startup")
                        end
                    end

                    DOOR_STATE = "CLOSED_SECURE"
                elseif CONFIG.door_mode == "single_sided"
                    and not CONFIG.request_to_exit_enabled then
                    DOOR_STATE = "OPEN_UNCLASSIFIED"
                else
                    DOOR_STATE = "OPEN_UNAUTHORIZED"
                end

                log(
                    "Door contact initial state: "
                    .. current_state
                    .. " | door state: "
                    .. DOOR_STATE
                )

                if current_state == "open" then
                    start_door_open_timer()
                end

                return
            end

            -- No change compared with the confirmed state.
            if current_state == last_state then
                candidate_state = current_state
                consecutive_reads = 0
                return
            end

            -- Require two consecutive readings of the new state.
            if current_state == candidate_state then
                consecutive_reads = consecutive_reads + 1
            else
                candidate_state = current_state
                consecutive_reads = 1
            end

            if consecutive_reads < 2 then
                return
            end

            local previous_state = last_state
            last_state = current_state
            consecutive_reads = 0

            CURRENT_DOOR_CONTACT_STATE = current_state

            local authorization_source = nil
            local authorization_reader = nil


            if current_state == "open" then
                if has_pending_authorization() then
                    authorization_source, authorization_reader =
                        get_pending_authorization_info()

                    clear_pending_authorizations()

                    DOOR_STATE = "OPEN_AUTHORIZED"

                    log("Door state: OPEN_AUTHORIZED - source: "
                        .. tostring(authorization_source))
                elseif CONFIG.door_mode == "single_sided"
                    and not CONFIG.request_to_exit_enabled then
                    DOOR_STATE = "OPEN_UNCLASSIFIED"

                    log("Door state: OPEN_UNCLASSIFIED")
                else
                    DOOR_STATE = "OPEN_UNAUTHORIZED"

                    log("Door state: OPEN_UNAUTHORIZED")
                    log("Door forced open")

                    if CONFIG.role == "master" then
                        record_master_event({
                            event_type = "door_forced_open",
                            door = CONFIG.door_number,
                            result = "forced_open",
                            source_device = "door" .. tostring(CONFIG.door_number)
                        })
                    elseif CONFIG.role == "slave" then
                        send_door_event_to_master(
                            "door_forced_open",
                            "forced_open"
                        )
                    end

                    if set_alarm_relay(true, false) then
                        ALARM_ACTIVE = true
                    end
                end

                start_door_open_timer()
            else
                DOOR_OPEN_TIMER:stop()

                RELAY_TIMER:stop()
                deactivate_door_relay()

                if ALARM_ACTIVE then
                    if set_alarm_relay(false, false) then
                        ALARM_ACTIVE = false
                        log("Alarm reset: door closed")
                    end
                end

                clear_pending_authorizations()

                if DOOR_RELAY_ACTIVE then
                    DOOR_STATE = "CLOSED_RELAY_ERROR"
                    log("Door state: CLOSED_RELAY_ERROR - shutdown pending")
                else
                    DOOR_STATE = "CLOSED_SECURE"
                    log("Door state: CLOSED_SECURE")
                end
            end

            local event_type =
                current_state == "open"
                and "door_open"
                or "door_closed"

            log(
                "Door contact: "
                .. previous_state
                .. " -> "
                .. current_state
                .. " | event: "
                .. event_type
                .. " | door: "
                .. tostring(CONFIG.door_number)
            )

            if CONFIG.role == "master" then
                record_master_event({
                    event_type = event_type,
                    door = CONFIG.door_number,
                    reader = authorization_reader,
                    authorization_source = authorization_source,
                    result = current_state,
                    source_device = "door" .. tostring(CONFIG.door_number)
                })
            elseif CONFIG.role == "slave" then
                send_door_event_to_master(
                    event_type,
                    current_state,
                    authorization_source,
                    authorization_reader
                )
            end
        end)
    end

    -- --------------------------------------------------------------
    -- REQUEST TO EXIT MONITORING
    -- --------------------------------------------------------------

    if CONFIG.door_mode == "single_sided"
        and CONFIG.request_to_exit_enabled then
        local request_to_exit_timer = uv.new_timer()

        local last_state = nil
        local candidate_state = nil
        local consecutive_reads = 0
        local read_error_reported = false

        request_to_exit_timer:start(0, 100, function()
            local value, err = read_request_to_exit()

            if not value then
                if not read_error_reported then
                    log(
                        "Request-to-exit read error: "
                        .. tostring(err)
                    )
                    read_error_reported = true
                end

                return
            end

            read_error_reported = false

            local active_value =
                CONFIG.request_to_exit_active_state == "low"
                and "0"
                or "1"

            local current_state =
                value == active_value
                and "pressed"
                or "released"

            -- First reading only establishes the initial state.
            if last_state == nil then
                last_state = current_state
                candidate_state = current_state
                return
            end

            -- No change compared with the confirmed state.
            if current_state == last_state then
                candidate_state = current_state
                consecutive_reads = 0
                return
            end

            -- Require two consecutive readings of the new state.
            if current_state == candidate_state then
                consecutive_reads = consecutive_reads + 1
            else
                candidate_state = current_state
                consecutive_reads = 1
            end

            if consecutive_reads < 2 then
                return
            end

            last_state = current_state
            consecutive_reads = 0

            if current_state == "pressed" then
                log("Request-to-exit pressed")

                start_authorization_window("rex")
                open_access()
            else
                log("Request-to-exit released")
            end
        end)
    end

    -- --------------------------------------------------------------
    -- LOKI EVENT SENDER
    -- --------------------------------------------------------------

    if CONFIG.role == "master" and CONFIG.loki_enabled then
        local loki_busy = false
        local loki_timer = uv.new_timer()

        loki_timer:start(1000, 1000, function()
            -- Do not start another request while one is in progress.
            if loki_busy or #LOKI_QUEUE == 0 then
                return
            end

            -- Remove the next event from the queue.
            local item = table.remove(LOKI_QUEUE, 1)
            loki_busy = true

            send_loki_item(item, function(success)
                loki_busy = false

                if not success then
                    log("Loki: event delivery failed")
                end
            end)
        end)
    end

    -- Run after all event handlers have been registered.
    local proxy_start_timer = uv.new_timer()
    proxy_start_timer:start(0, 0, function()
        proxy_start_timer:stop()
        proxy_start_timer:close()
        local ok, err = pcall(proxy_manage, admin_poller ~= nil)
        if not ok then
            ADMIN_PROXY_READY = false
            log("Administrative proxy manager failed: " .. tostring(err))
        end
    end)

    if CONFIG.role == "master" then
        local tls_start_timer, timer_err = uv.new_timer()
        if not tls_start_timer then
            log("Master TLS: cannot create startup timer: " .. tostring(timer_err))
        else
            local started, start_err = tls_start_timer:start(0, 0, function()
                tls_start_timer:stop()
                tls_start_timer:close()
                local ok, provision_err = pcall(tls_generate_master_identity,
                    function(ready, reason)
                        if ready then
                            start_master_https_listener()
                        else
                            log("Master TLS unavailable: " .. tostring(reason))
                            log("HTTPS authorization API remains disabled")
                        end
                    end)
                if not ok then
                    log("Master TLS: provisioning handler error: " ..
                        tostring(provision_err))
                end
            end)
            if not started then
                tls_start_timer:close()
                log("Master TLS: could not schedule provisioning: " ..
                    tostring(start_err))
            end
        end
    end

    uv.run()

    for _, reader in ipairs(wiegand_readers) do
        reader.poller:stop()
        reader.poller:close()
        uv.fs_close(reader.fd)
    end
end

main()
