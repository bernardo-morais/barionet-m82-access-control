#!/usr/bin/env lua

local uv = require("luv")
local cjson = require("cjson")
local socket = require("socket")

local DEVICE = "/dev/wiegand0"
local CONFIG_FILE = "config.json"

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
    end
end

-- ------------------------------------------------------------------
-- MAIN LOOP
-- ------------------------------------------------------------------

local function main()
    local fd = assert(uv.fs_open(DEVICE, "r", 0))

    log("Monitoring " .. DEVICE)
    log("Configured role: " .. tostring(CONFIG.role) .. ", door: " .. tostring(CONFIG.door_number))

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
