local socket = require("socket")
local cjson = require("cjson")

local DATABASE_FILE = "access.csv"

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
        print("Could not open access database")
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
                door4 = fields[6],
                door5 = fields[7],
                door6 = fields[8],
                door7 = fields[9],
                door8 = fields[10]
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

local database = load_access_database()

if not database then
    print("Failed to load access database")
    return
end

print("Access database loaded successfully")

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

            if ok and type(decoded) == "table" then
                request_data = decoded
            else
                print("Invalid JSON request")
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
        elseif type(door) ~= "number"
            or door % 1 ~= 0
            or door < 1
            or door > 8 then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid door"
            })
        elseif type(reader) ~= "number"
            or (reader ~= 1 and reader ~= 2) then
            status = "400 Bad Request"

            response_body = cjson.encode({
                error = "invalid reader"
            })
        else
            status = "200 OK"

            local authorized = is_authorized(database, badge_id, door)

            if authorized then
                print("Authorization result: ALLOW")

                response_body = cjson.encode({
                    result = "allow"
                })
            else
                print("Authorization result: DENY")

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
    end

    client:close()
end
