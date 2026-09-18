#!/usr/bin/env lua

local uv = require("luv")
local cjson = require("cjson")
local socket = require("socket")

local DEVICE = "/dev/wiegand0"
local CONFIG_FILE = "config.json"
local DATABASE_FILE = "access.csv"

local DEFAULT_CONFIG = {
    role = "slave",
    door_number = 3,
    master_address = "192.168.1.100",
    master_port = 8080,
    api_key = "example-secret-key",
    use_https = false,
    reader1_enabled = true,
    reader2_enabled = true,
    door_mode = "secured_both_sides",
    unlock_time_ms = 3000,
    door_contact_enabled = true,
    door_contact_active_state = "open",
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

    local file = io.open(CONFIG_FILE, "r")

    if not file then
        return config
    end

    local contents = file:read("*a")
    file:close()

    local ok, decoded = pcall(cjson.decode, contents)

    if not ok or type(decoded) ~= "table" then
        return config
    end

    local values = decoded.AppParam

    if type(values) == "table" then
        values = values.access_control or values
    end

    if type(values) == "table" then
        for key, value in pairs(values) do
            config[key] = value
        end
    end

    return config
end

local CONFIG = load_config()
local RELAY1_VALUE = "/sys/kernel/bm82/relays/1/value"


local function log(message)
    print(message)

    -- Send messages to syslog as well, so they can be seen in the
    -- Barionet Flexa LOGS tab.
    local safe_message = tostring(message):gsub("'", "'\\''")
    os.execute("logger -t ACCESS_CONTROL '" .. safe_message .. "'")
end

-- ------------------------------------------------------------------
-- WIEGAND UTILITIES
-- ------------------------------------------------------------------

local function extract_bits(data)
    local value = 0

    for i = 1, #data do
        value = (value << 8) | data[i]
    end

    return value
end

local function extract_card_number(data)
    local raw_value = extract_bits(data)
    local shifted_value = raw_value >> 1
    local card_number = shifted_value & 0xFFFFFF

    return card_number
end

-- ------------------------------------------------------------------
-- ACCESS CONTROL LOGIC
-- ------------------------------------------------------------------

local function open_access()
    local success, error_message = pcall(function()
        -- Read current relay state.
        local relay = io.open(RELAY1_VALUE, "r")

        if not relay then
            error("Could not open relay file for reading")
        end

        local current_state = relay:read("*l")
        relay:close()

        -- Toggle the state.
        local new_state

        if current_state == "0" then
            new_state = "1"
        elseif current_state == "1" then
            new_state = "0"
        else
            error("Invalid relay state: " .. tostring(current_state))
        end

        relay = io.open(RELAY1_VALUE, "w")

        if not relay then
            error("Could not open relay file for writing")
        end

        relay:write(new_state)
        relay:close()

        log("Relay changed from " .. current_state .. " to " .. new_state)
    end)

    if not success then
        log("Relay control error: " .. tostring(error_message))
    end
end


local function request_authorization(badge_id, door, reader)
    local body = cjson.encode({
        badge_id = badge_id,
        door = door,
        reader = reader
    })


    local client = socket.tcp()

    if not client then
        log("Could not create TCP socket")
        return false
    end


    client:settimeout(5)


    local success, error_message =
        client:connect(
            CONFIG.master_address,
            CONFIG.master_port
        )


    if not success then
        log(
            "Could not connect to master: "
            .. tostring(error_message)
        )

        client:close()

        return false
    end


    local request =
        "POST /api/v1/access/check HTTP/1.1\r\n" ..
        "Host: " ..
        CONFIG.master_address ..
        ":" ..
        CONFIG.master_port ..
        "\r\n" ..
        "X-API-Key: " ..
        CONFIG.api_key ..
        "\r\n" ..
        "Content-Type: application/json\r\n" ..
        "Content-Length: " ..
        #body ..
        "\r\n" ..
        "Connection: close\r\n" ..
        "\r\n" ..
        body


    local sent, send_error =
        client:send(request)


    if not sent then
        log(
            "Send error: "
            .. tostring(send_error)
        )

        client:close()

        return false
    end


    local response, receive_error =
        client:receive("*a")


    client:close()


    if not response then
        log(
            "Receive error: "
            .. tostring(receive_error)
        )

        return false
    end


    local _, response_body =
        response:match("^(.-)\r\n\r\n(.*)$")


    if not response_body then
        log("Invalid HTTP response")

        return false
    end


    local ok, decoded =
        pcall(cjson.decode, response_body)


    if not ok then
        log(
            "Invalid JSON response: "
            .. tostring(decoded)
        )

        return false
    end


    if decoded.result == "allow" then
        return true
    end


    return false
end
-- ------------------------------------------------------------------
-- ACCESS DATABASE
-- ------------------------------------------------------------------

local function split_csv_line(line)
    local fields = {}

    for field in string.gmatch(line, "([^,]+)") do
        fields[#fields + 1] = field
    end

    return fields
end


local function load_access_database()
    local database = {}

    local file = io.open(DATABASE_FILE, "r")

    if not file then
        log("Could not open access database")
        return nil
    end

    local first_line = true

    for line in file:lines() do
        if first_line then
            first_line = false
        else
            local fields = split_csv_line(line)

            local badge_id = fields[1]

            database[badge_id] = {
                name = fields[2],
                door1 = fields[3],
                door2 = fields[4],
                door3 = fields[5],
                door4 = fields[6]
            }
        end
    end

    file:close()

    return database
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

local database = nil

if CONFIG.role == "master" then
    database = load_access_database()

    if database then
        log("Access database loaded successfully")
    else
        log("Failed to load access database")
    end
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
        "Authorization API listening on port "
        .. tostring(CONFIG.master_port)
    )

    return server
end

local function handle_authorization_client(client)
    client:settimeout(5)

    local request_line = client:receive("*l")

    if not request_line then
        client:close()
        return
    end

    local headers = {}

    while true do
        local line = client:receive("*l")

        if not line or line == "" then
            break
        end

        local name, value =
            line:match("^([^:]+):%s*(.*)$")

        if name and value then
            headers[name:lower()] = value
        end
    end

    local method, path, http_version =
        request_line:match("^(%S+)%s+(%S+)%s+(%S+)$")

    local api_key = headers["x-api-key"]

    local content_length =
        tonumber(headers["content-length"]) or 0

    local body = ""

    if content_length > 0 then
        body = client:receive(content_length) or ""
    end

    local request_data = nil

    if body ~= "" then
        local ok, decoded =
            pcall(cjson.decode, body)

        if ok then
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

    if method ~= "POST"
        or path ~= "/api/v1/access/check" then
        status = "404 Not Found"

        response_body = cjson.encode({
            error = "not found"
        })
    elseif api_key ~= CONFIG.api_key then
        status = "401 Unauthorized"

        response_body = cjson.encode({
            error = "invalid api key"
        })
    elseif not request_data then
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
    else
        status = "200 OK"

        local authorized = false

        if database then
            authorized =
                is_authorized(database, badge_id, door)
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

            response_body = cjson.encode({
                result = "deny"
            })
        end
    end

    local response =
        "HTTP/1.1 " .. status .. "\r\n" ..
        "Content-Type: application/json\r\n" ..
        "Content-Length: " .. #response_body .. "\r\n" ..
        "Connection: close\r\n" ..
        "\r\n" ..
        response_body

    client:send(response)
    client:close()
end
-- ------------------------------------------------------------------
-- FRAME PROCESSING
-- ------------------------------------------------------------------

local function process(buf)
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

    local card_number = extract_card_number(data)

    local badge_id = string.format("%010d", card_number)

    log("Badge ID: " .. badge_id)

    if CONFIG.role == "slave" then
        local door = CONFIG.door_number
        local reader = 1

        local authorized = request_authorization(badge_id, door, reader)

        if authorized then
            log("Access: ALLOW")
            open_access()
        else
            log("Access: DENY")
        end
    elseif CONFIG.role == "master" then
        local door = CONFIG.door_number
        local reader = 1

        if not database then
            log("Access: DENY - database unavailable")
            return
        end

        local authorized = is_authorized(database, badge_id, door)

        if authorized then
            log("Access: ALLOW")
            open_access()
        else
            log("Access: DENY")
        end
    end
end

-- ------------------------------------------------------------------
-- MAIN LOOP
-- ------------------------------------------------------------------

local function main()
    local fd = assert(uv.fs_open(DEVICE, "r", 0))

    log("Monitoring " .. DEVICE)
    log("Configured role: " .. tostring(CONFIG.role) .. ", door: " .. tostring(CONFIG.door_number))

    local authorization_server = nil

    if CONFIG.role == "master" then
        authorization_server = start_authorization_server()

        if not authorization_server then
            log("Failed to start authorization API")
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
                        handle_authorization_client(client)
                    end
                end
            end
        )
    end

    local poller = assert(uv.new_poll(fd))

    poller:start("r", function(err, events)
        if err then
            log("poll error: " .. tostring(err))
            return
        end

        if events and events:find("r", 1, true) then
            local data, read_error = uv.fs_read(fd, 9, -1)

            if not data then
                if read_error and not tostring(read_error):find("EAGAIN", 1, true) then
                    log("Wiegand read error: " .. tostring(read_error))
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

            process(buf)
        end
    end)

    uv.run()

    poller:stop()
    poller:close()
    uv.fs_close(fd)
end

main()
