-- ioBroker Zigbee Network-Aware Resolver
-- Wireshark 4.2+
--
-- TSV format:
-- EXT_PAN_ID <TAB> PAN_ID <TAB> NWK_ADDRESS <TAB> DEVICE_NAME
--
-- Device records come from shepherd.db.
-- PAN ID and Extended PAN ID come from the corresponding nvbackup.json.
--
-- Important limitation:
-- The Extended PAN ID is not included in ordinary Zigbee data frames.
-- A packet can be associated with an EPID through its 16-bit PAN ID only
-- when that PAN ID belongs to exactly one configured EPID in this mapping.
-- If multiple configured networks use the same PAN ID, the resolver marks
-- the packet ambiguous instead of guessing.

-- Keep zigbee_devices.tsv beside this Lua file. This makes the plugin portable:
-- no user-specific or installation-specific absolute path is required.
local source = debug.getinfo(1, "S").source
local script_path = source:sub(1, 1) == "@" and source:sub(2) or nil
local script_dir = script_path and script_path:match("^(.*)/[^/]*$") or "."
local MAP_FILE = script_dir .. "/zigbee_devices.tsv"

local networks = {}
local device_count = 0
local network_count = 0

--------------------------------------------------
-- Load device mappings
--------------------------------------------------

local file = io.open(MAP_FILE, "r")

if file then
    for line in file:lines() do
        local epid, pan, nwk, name =
            line:match("^(%x+)\t(%x+)\t(%x+)\t(.*)$")

        if epid and pan and nwk and name then
            epid = epid:lower()

            local pan_id = tonumber(pan, 16)
            local nwk_addr = tonumber(nwk, 16)

            if #epid == 16
                and pan_id and pan_id >= 0 and pan_id <= 0xFFFF
                and nwk_addr and nwk_addr >= 0 and nwk_addr <= 0xFFFF then

                if not networks[epid] then
                    networks[epid] = {}
                end

                if not networks[epid][pan_id] then
                    networks[epid][pan_id] = {}
                    network_count = network_count + 1
                end

                if not networks[epid][pan_id][nwk_addr] then
                    networks[epid][pan_id][nwk_addr] = {}
                end

                table.insert(
                    networks[epid][pan_id][nwk_addr],
                    name
                )

                device_count = device_count + 1
            end
        end
    end

    file:close()

    print(string.format(
        "Zigbee resolver loaded: %d devices in %d EPID/PAN networks",
        device_count,
        network_count
    ))
else
    print("Zigbee resolver ERROR: Cannot open " .. MAP_FILE)
end

--------------------------------------------------
-- Wireshark fields
--------------------------------------------------

local nwk_src = Field.new("zbee_nwk.src")
local nwk_dst = Field.new("zbee_nwk.dst")

local mac_src_pan = Field.new("wpan.src_pan")
local mac_dst_pan = Field.new("wpan.dst_pan")

--------------------------------------------------
-- Custom Wireshark protocol
--------------------------------------------------

local zigbee_names = Proto(
    "zigbee_names",
    "ioBroker Zigbee Device Names"
)

local src_name = ProtoField.string(
    "zigbee_names.src_name",
    "Source device"
)

local dst_name = ProtoField.string(
    "zigbee_names.dst_name",
    "Destination device"
)

zigbee_names.fields = {
    src_name,
    dst_name
}

--------------------------------------------------
-- Get numeric field value
--------------------------------------------------

local function get_value(field)
    if not field then
        return nil
    end

    return tonumber(field.value)
end

--------------------------------------------------
-- Collect candidates for an NWK address.
-- If PAN ID is supplied, consider every configured EPID using that PAN.
--------------------------------------------------

local function find_candidates(addr, pan_id)
    local matches = {}
    local matching_epids = {}

    for epid, pans in pairs(networks) do
        for known_pan, nwks in pairs(pans) do
            if pan_id == nil or pan_id == known_pan then
                matching_epids[epid] = true
                local names = nwks[addr]
                if names then
                    for _, name in ipairs(names) do
                        table.insert(matches, {
                            epid = epid,
                            pan = known_pan,
                            name = name
                        })
                    end
                end
            end
        end
    end

    local epid_count = 0
    for _ in pairs(matching_epids) do
        epid_count = epid_count + 1
    end

    return matches, epid_count, matching_epids
end

--------------------------------------------------
-- Format a match
--------------------------------------------------

local function describe_match(match, addr)
    return string.format(
        "%s [EPID 0x%s, PAN 0x%04X, NWK 0x%04X]",
        match.name,
        match.epid:upper(),
        match.pan,
        addr
    )
end

--------------------------------------------------
-- Resolve device by Extended PAN ID, PAN ID and NWK address
--------------------------------------------------

local function resolve(addr, pan_id)
    if addr == nil then
        return nil
    end

    -- Special Zigbee NWK addresses (normally used as destinations).
    local special_addresses = {
        [0xFFFC] = "Broadcast to routers",
        [0xFFFD] = "Broadcast to non-sleepy devices",
        [0xFFFF] = "Broadcast to all devices",
        [0xFFFE] = "Reserved NWK address",
        [0xFFFB] = "Broadcast to low-power routers"
    }

    if special_addresses[addr] then
        return string.format(
            "%s [0x%04X]",
            special_addresses[addr],
            addr
        )
    end

    local matches, epid_count, matching_epids = find_candidates(addr, pan_id)

    -- PAN ID is only 16 bits. If more than one configured network uses it,
    -- the data frame does not contain enough information to choose an EPID.
    -- Do not resolve based on a coincidentally unique NWK address.
    if pan_id ~= nil and epid_count > 1 then
        local epid_list = {}
        for epid in pairs(matching_epids) do
            table.insert(epid_list, "0x" .. epid:upper())
        end
        table.sort(epid_list)

        local possible_names = {}
        for _, match in ipairs(matches) do
            table.insert(possible_names, describe_match(match, addr))
        end

        local suffix = #possible_names > 0
            and ("; matching address entries: " .. table.concat(possible_names, " | "))
            or ""

        return string.format(
            "AMBIGUOUS NETWORK - PAN 0x%04X is used by EPIDs %s, NWK 0x%04X%s",
            pan_id,
            table.concat(epid_list, ", "),
            addr,
            suffix
        )
    end

    if #matches == 1 then
        return describe_match(matches[1], addr)
    end

    if #matches > 1 then
        local descriptions = {}
        for _, match in ipairs(matches) do
            table.insert(descriptions, describe_match(match, addr))
        end
        local prefix = pan_id == nil
            and "AMBIGUOUS - PAN unavailable"
            or string.format("AMBIGUOUS - PAN 0x%04X", pan_id)
        return string.format(
            "%s [NWK 0x%04X]: %s",
            prefix,
            addr,
            table.concat(descriptions, " | ")
        )
    end

    if pan_id ~= nil then
        if epid_count == 0 then
            return string.format(
                "Foreign/unknown network [PAN 0x%04X, NWK 0x%04X]",
                pan_id,
                addr
            )
        end
        return string.format(
            "Unknown device [PAN 0x%04X, NWK 0x%04X]",
            pan_id,
            addr
        )
    end

    return string.format(
        "Unknown device [NWK 0x%04X, PAN unavailable]",
        addr
    )
end

--------------------------------------------------
-- Post-dissector
--------------------------------------------------

function zigbee_names.dissector(buffer, pinfo, tree)
    local src = nwk_src()
    local dst = nwk_dst()

    if not src and not dst then
        return
    end

    -- Read MAC PAN IDs.
    local src_pan = get_value(mac_src_pan())
    local dst_pan = get_value(mac_dst_pan())

    -- Keep the previous PAN-compression fallback.
    if src_pan == nil then
        src_pan = dst_pan
    end

    if dst_pan == nil then
        dst_pan = src_pan
    end

    local subtree = tree:add(
        zigbee_names,
        "ioBroker Zigbee Device Names"
    )

    if src then
        local addr = get_value(src)
        local name = resolve(addr, src_pan)

        if name then
            subtree:add(src_name, name)
        end
    end

    if dst then
        local addr = get_value(dst)
        local name = resolve(addr, dst_pan)

        if name then
            subtree:add(dst_name, name)
        end
    end
end

--------------------------------------------------
-- Register post-dissector
--------------------------------------------------

register_postdissector(zigbee_names)

print("ioBroker Zigbee EPID-aware resolver registered")
