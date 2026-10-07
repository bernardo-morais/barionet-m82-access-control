local socket = require("socket")
local cjson = require("cjson")

-- Standalone HTTP authorization test.
-- The production HTTP/HTTPS client is implemented in main.lua.
local MASTER_ADDRESS = "192.168.20.88"
local MASTER_PORT = 8080
local API_KEY = "example-secret-key"


local function request_authorization(badge_id, door, reader)
    local body = cjson.encode({
        badge_id = badge_id,
        door = door,
        reader = reader
    })


    local client = socket.tcp()

    if not client then
        print("Could not create TCP socket")
        return false
    end


    client:settimeout(5)


    local success, error_message =
        client:connect(MASTER_ADDRESS, MASTER_PORT)


    if not success then
        print("Could not connect to master: " .. tostring(error_message))

        client:close()

        return false
    end


    local request =
        "POST /api/v1/access/check HTTP/1.1\r\n" ..
        "Host: " .. MASTER_ADDRESS .. ":" .. MASTER_PORT .. "\r\n" ..
        "X-API-Key: " .. API_KEY .. "\r\n" ..
        "Content-Type: application/json\r\n" ..
        "Content-Length: " .. #body .. "\r\n" ..
        "Connection: close\r\n" ..
        "\r\n" ..
        body


    local sent, send_error =
        client:send(request)


    if not sent then
        print("Send error: " .. tostring(send_error))

        client:close()

        return false
    end


    local response, receive_error =
        client:receive("*a")


    client:close()


    if not response then
        print("Receive error: " .. tostring(receive_error))

        return false
    end


    local response_headers, response_body =
        response:match("^(.-)\r\n\r\n(.*)$")


    if not response_body then
        print("Invalid HTTP response")

        return false
    end

    local status_code = tonumber(
        response_headers:match("^HTTP/%d+%.%d+%s+(%d+)")
    )

    if status_code ~= 200 then
        print("Authorization request failed: HTTP "
            .. tostring(status_code))

        return false
    end


    local ok, decoded =
        pcall(cjson.decode, response_body)

    if not ok or type(decoded) ~= "table" then
        print("Invalid JSON response")

        return false
    end


    if decoded.result == "allow" then
        return true
    end


    return false
end


-- ------------------------------------------------------------------
-- TEST
-- ------------------------------------------------------------------

local badge_id = "0008352059"
local door = 3
local reader = 1


local authorized =
    request_authorization(badge_id, door, reader)


print("Authorized: " .. tostring(authorized))
