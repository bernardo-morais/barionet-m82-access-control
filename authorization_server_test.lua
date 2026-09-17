local socket = require("socket")
local cjson = require("cjson")

local PORT = 8080

local server = assert(socket.bind("*", PORT))

print("Authorization API listening on port " .. PORT)

while true do

    local client = server:accept()

    client:settimeout(5)

    local request_line = client:receive("*l")

    if request_line then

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


        print("Request received:")
        print(request_line)


        local method, path, http_version =
            request_line:match("^(%S+)%s+(%S+)%s+(%S+)$")


        print("Method: " .. tostring(method))
        print("Path: " .. tostring(path))
        print("HTTP version: " .. tostring(http_version))


        local api_key = headers["x-api-key"]

        local content_length = tonumber(headers["content-length"]) or 0

        local body = ""

        if content_length > 0 then
            body = client:receive(content_length) or ""
        end

        print("Content-Length: " .. tostring(content_length))
        print("Body: " .. tostring(body))

        local request_data = nil

        if body ~= "" then
            local ok, decoded = pcall(cjson.decode, body)

            if ok then
                request_data = decoded
            else
                print("JSON decode error: " .. tostring(decoded))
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

        print("Badge ID: " .. tostring(badge_id))
        print("Door: " .. tostring(door))
        print("Reader: " .. tostring(reader))

        local status
        local response_body


        if method ~= "POST"
            or path ~= "/api/v1/access/check" then

            status = "404 Not Found"

            response_body = cjson.encode({
                error = "not found"
            })


        elseif api_key ~= "example-secret-key" then

            status = "401 Unauthorized"

            response_body = cjson.encode({
                error = "invalid api key"
            })


        elseif not request_data then
            
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid json"
            })
        elseif badge_id == nil or door == nil or reader == nil then

            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "missing required fields"
            })
        else

            status = "200 OK"

            response_body = cjson.encode({
                result = "allow"
            })

        end


        local response =
            "HTTP/1.1 " .. status .. "\r\n" ..
            "Content-Type: application/json\r\n" ..
            "Content-Length: " .. #response_body .. "\r\n" ..
            "Connection: close\r\n" ..
            "\r\n" ..
            response_body


        client:send(response)

    end

    client:close()
end