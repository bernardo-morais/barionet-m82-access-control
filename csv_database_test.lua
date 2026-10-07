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

    print("Access database opened successfully")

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


local database = load_access_database()

if not database then
    return
end


local function is_authorized(badge_id, door)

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


local test_badge = "9999999999"
local test_door = 1

local authorized = is_authorized(test_badge, test_door)

print("Badge ID: " .. test_badge)
print("Door: " .. tostring(test_door))
print("Authorized: " .. tostring(authorized))