local hexio = require "hexio"

local M = {
  name = "coap",
  desc = "CoAP (RFC 7252): message header, method and response codes, option walk, payload marker",
  coverage = "version 1 header and token; method codes 0.01-0.07; response classes 2, 4, 5; extended delta and length nibbles; Uri-Path, Uri-Query, Content-Format and other registry options; payload marker and payload",
}

local msgtypes = { [0] = "Confirmable", [1] = "Non-confirmable", [2] = "Acknowledgement", [3] = "Reset" }

local methods = { [1] = "GET", [2] = "POST", [3] = "PUT", [4] = "DELETE", [5] = "FETCH", [6] = "PATCH", [7] = "iPATCH" }

local responses = {
  [201] = "Created", [202] = "Deleted", [203] = "Valid", [204] = "Changed", [205] = "Content",
  [400] = "Bad Request", [401] = "Unauthorized", [402] = "Bad Option", [403] = "Forbidden",
  [404] = "Not Found", [405] = "Method Not Allowed", [406] = "Not Acceptable",
  [408] = "Request Entity Incomplete", [412] = "Precondition Failed",
  [413] = "Request Entity Too Large", [415] = "Unsupported Content-Format",
  [500] = "Internal Server Error", [501] = "Not Implemented", [502] = "Bad Gateway",
  [503] = "Service Unavailable", [504] = "Gateway Timeout", [505] = "Proxying Not Supported",
}

local optnames = {
  [1] = "if_match", [3] = "uri_host", [4] = "etag", [5] = "if_none_match", [7] = "uri_port",
  [8] = "location_path", [11] = "uri_path", [12] = "content_format", [14] = "max_age",
  [15] = "uri_query", [17] = "accept", [20] = "location_query", [23] = "block2",
  [27] = "block1", [28] = "size2", [35] = "proxy_uri", [39] = "proxy_scheme", [60] = "size1",
}

local formats = {
  [0] = "text/plain", [40] = "application/link-format", [41] = "application/xml",
  [42] = "application/octet-stream", [43] = "application/exi", [44] = "application/json",
  [45] = "application/cbor",
}

local function add(fields, name, value, size)
  fields[#fields + 1] = { name = name, value = value, size = size }
end

local function decodeuint(value)
  local n = #value
  if n == 0 then
    return 0
  end
  if n > 4 then
    return nil
  end
  local v = 0
  for i = 1, n do
    v = v * 256 + value:byte(i)
  end
  return v
end

local function codename(code)
  if code == 0 then
    return "0.00", "EMPTY"
  end
  local class = code >> 5
  local detail = code & 31
  local label = string.format("%d.%02d", class, detail)
  if class == 0 then
    return label, methods[detail] or string.format("unknown method %s", label)
  end
  return label, responses[class * 100 + detail] or string.format("unknown response %s", label)
end

local function readext(buf, pos, nibble, what)
  if nibble < 13 then
    return nibble, pos
  end
  if nibble == 13 then
    local b = hexio.u8(buf, pos)
    if not b then
      return nil, "coap: truncated extended " .. what
    end
    return b + 13, pos + 1
  end
  if nibble == 14 then
    if #buf < pos + 1 then
      return nil, "coap: truncated extended " .. what
    end
    return hexio.u16(buf, pos) + 269, pos + 2
  end
  return nil, "coap: reserved " .. what .. " nibble 15"
end

function M.decode(buf)
  if type(buf) ~= "string" then
    return nil, "coap: payload is not a byte string"
  end
  if #buf < 4 then
    return nil, string.format("coap: payload too short for fixed header (got %d bytes, need 4)", #buf)
  end
  local b0 = hexio.u8(buf, 1)
  local ver = (b0 >> 6) & 3
  local typ = (b0 >> 4) & 3
  local tkl = b0 & 15
  if ver ~= 1 then
    return nil, string.format("coap: unsupported version %d (only version 1 is decoded)", ver)
  end
  if tkl > 8 then
    return nil, string.format("coap: token length %d exceeds maximum of 8", tkl)
  end
  if #buf < 4 + tkl then
    return nil, string.format("coap: truncated token (need %d bytes, %d available)", tkl, #buf - 4)
  end
  local code = hexio.u8(buf, 2)
  local mid = hexio.u16(buf, 3)
  local codestr, cname = codename(code)
  local fields = {}
  add(fields, "coap.version", ver, 1)
  add(fields, "coap.type", msgtypes[typ], 1)
  add(fields, "coap.tkl", tkl, 0)
  add(fields, "coap.code_raw", code, 1)
  add(fields, "coap.code", codestr, 0)
  add(fields, "coap.code_name", cname, 0)
  add(fields, "coap.message_id", mid, 2)
  if tkl > 0 then
    add(fields, "coap.token", hexio.tohex(buf:sub(5, 4 + tkl)), tkl)
  end
  local pos = 5 + tkl
  local optnum = 0
  local path, query, location = {}, {}, {}
  while pos <= #buf do
    local b = hexio.u8(buf, pos)
    if b == 0xFF then
      local payload = buf:sub(pos + 1)
      if #path > 0 then
        add(fields, "coap.path", table.concat(path, "/"), 0)
      end
      if #query > 0 then
        add(fields, "coap.query", table.concat(query, "&"), 0)
      end
      if #location > 0 then
        add(fields, "coap.location_path", table.concat(location, "/"), 0)
      end
      add(fields, "coap.payload", payload, #payload)
      add(fields, "coap.payload_length", #payload, 0)
      return fields
    end
    local delta
    delta, pos = readext(buf, pos + 1, b >> 4, "option delta")
    if not delta then
      return nil, pos
    end
    local olen
    olen, pos = readext(buf, pos, b & 15, "option length")
    if not olen then
      return nil, pos
    end
    if pos + olen - 1 > #buf then
      return nil, string.format("coap: truncated option value (need %d bytes, %d available)", olen, #buf - pos + 1)
    end
    optnum = optnum + delta
    local value = buf:sub(pos, pos + olen - 1)
    pos = pos + olen
    local optname = optnames[optnum] or string.format("option_%d", optnum)
    if optnum == 11 then
      add(fields, "coap.uri_path", value, olen)
      path[#path + 1] = value
    elseif optnum == 15 then
      add(fields, "coap.uri_query", value, olen)
      query[#query + 1] = value
    elseif optnum == 8 then
      add(fields, "coap.location_path", value, olen)
      location[#location + 1] = value
    elseif optnum == 12 or optnum == 17 then
      local prefix = optnum == 12 and "content_format" or "accept"
      local num = decodeuint(value)
      add(fields, "coap." .. prefix, num, olen)
      add(fields, "coap." .. prefix .. "_name", formats[num] or "unknown format", 0)
    elseif optnum == 5 then
      add(fields, "coap.if_none_match", "", 0)
    elseif optnum == 1 or optnum == 4 then
      add(fields, "coap." .. optname, hexio.tohex(value), olen)
    elseif optnum == 35 or optnum == 39 then
      add(fields, "coap." .. optname, value, olen)
    elseif optnum == 14 or optnum == 28 or optnum == 60 or optnum == 7 or optnum == 23 or optnum == 27 then
      add(fields, "coap." .. optname, decodeuint(value), olen)
    else
      add(fields, "coap." .. optname, hexio.tohex(value), olen)
    end
  end
  if #path > 0 then
    add(fields, "coap.path", table.concat(path, "/"), 0)
  end
  if #query > 0 then
    add(fields, "coap.query", table.concat(query, "&"), 0)
  end
  if #location > 0 then
    add(fields, "coap.location_path", table.concat(location, "/"), 0)
  end
  return fields
end

return M
