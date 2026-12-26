local hexio = require "hexio"

local M = {
  name = "mqtt",
  desc = "MQTT 3.1.1: fixed header, CONNECT, CONNACK, PUBLISH, SUBSCRIBE, DISCONNECT",
  coverage = "fixed header type and flags; remaining length varint 1-4 bytes; CONNECT full field walk; CONNACK return codes; PUBLISH qos 0-2; SUBSCRIBE filter list; PUBACK family packet ids; PINGREQ, PINGRESP, DISCONNECT; unknown types kept as raw body",
}

local typenames = {
  [1] = "CONNECT", [2] = "CONNACK", [3] = "PUBLISH", [4] = "PUBACK",
  [5] = "PUBREC", [6] = "PUBREL", [7] = "PUBCOMP", [8] = "SUBSCRIBE",
  [9] = "SUBACK", [10] = "UNSUBSCRIBE", [11] = "UNSUBACK", [12] = "PINGREQ",
  [13] = "PINGRESP", [14] = "DISCONNECT",
}

local returncodes = {
  [0] = "connection accepted",
  [1] = "unacceptable protocol version",
  [2] = "identifier rejected",
  [3] = "server unavailable",
  [4] = "bad user name or password",
  [5] = "not authorized",
}

local subacknames = {
  [0] = "success qos 0", [1] = "success qos 1", [2] = "success qos 2", [128] = "failure",
}

local function add(fields, name, value, size)
  fields[#fields + 1] = { name = name, value = value, size = size }
end

local function readvarint(buf, pos)
  local value, mult = 0, 1
  for i = 0, 3 do
    local b = buf:byte(pos + i)
    if not b then
      return nil, "mqtt: truncated remaining length varint"
    end
    value = value + (b % 128) * mult
    if b < 128 then
      return value, i + 1
    end
    mult = mult * 128
  end
  return nil, "mqtt: remaining length varint exceeds 4 bytes"
end

local function readstring(buf, pos, what)
  if #buf < pos + 1 then
    return nil, string.format("mqtt: truncated %s (length bytes missing)", what)
  end
  local len = hexio.u16(buf, pos)
  local avail = #buf - pos - 2
  if avail < 0 then
    avail = 0
  end
  if #buf < pos + 1 + len then
    return nil, string.format("mqtt: truncated %s (needs %d bytes, %d available)", what, len, avail)
  end
  return buf:sub(pos + 2, pos + 1 + len), pos + 2 + len
end

local function decodeconnect(fields, body)
  if #body < 10 then
    return nil, string.format("mqtt: truncated CONNECT body (got %d bytes, need at least 10)", #body)
  end
  local pname, pos = readstring(body, 1, "CONNECT protocol name")
  if not pname then
    return nil, pos
  end
  local level = hexio.u8(body, pos)
  local cflags = hexio.u8(body, pos + 1)
  local keepalive = hexio.u16(body, pos + 2)
  pos = pos + 4
  if cflags & 1 ~= 0 then
    return nil, "mqtt: CONNECT reserved flag bit is set"
  end
  local will = (cflags >> 2) & 1
  local willqos = (cflags >> 3) & 3
  if will == 0 and willqos ~= 0 then
    return nil, "mqtt: will QoS is set without will flag"
  end
  if will == 0 and (cflags >> 5) & 1 ~= 0 then
    return nil, "mqtt: will retain is set without will flag"
  end
  local usernameflag = (cflags >> 7) & 1
  local passwordflag = (cflags >> 6) & 1
  if passwordflag == 1 and usernameflag == 0 then
    return nil, "mqtt: password flag is set without user name flag"
  end
  add(fields, "mqtt.protocol_name", pname, #pname + 2)
  add(fields, "mqtt.protocol_level", level, 1)
  add(fields, "mqtt.clean_session", (cflags >> 1) & 1, 0)
  add(fields, "mqtt.will_flag", will, 0)
  if will == 1 then
    add(fields, "mqtt.will_qos", willqos, 0)
    add(fields, "mqtt.will_retain", (cflags >> 5) & 1, 0)
  end
  add(fields, "mqtt.username_flag", usernameflag, 0)
  add(fields, "mqtt.password_flag", passwordflag, 0)
  add(fields, "mqtt.keep_alive", keepalive, 2)
  local cid
  cid, pos = readstring(body, pos, "CONNECT client id")
  if not cid then
    return nil, pos
  end
  add(fields, "mqtt.client_id", cid, #cid + 2)
  if will == 1 then
    local wtopic
    wtopic, pos = readstring(body, pos, "CONNECT will topic")
    if not wtopic then
      return nil, pos
    end
    add(fields, "mqtt.will_topic", wtopic, #wtopic + 2)
    local wpayload
    wpayload, pos = readstring(body, pos, "CONNECT will payload")
    if not wpayload then
      return nil, pos
    end
    add(fields, "mqtt.will_payload", wpayload, #wpayload + 2)
  end
  if usernameflag == 1 then
    local user
    user, pos = readstring(body, pos, "CONNECT user name")
    if not user then
      return nil, pos
    end
    add(fields, "mqtt.username", user, #user + 2)
  end
  if passwordflag == 1 then
    local pass
    pass, pos = readstring(body, pos, "CONNECT password")
    if not pass then
      return nil, pos
    end
    add(fields, "mqtt.password", pass, #pass + 2)
  end
  if pos <= #body then
    return nil, string.format("mqtt: %d trailing bytes after CONNECT body", #body - pos + 1)
  end
  return fields
end

local function decodepublish(fields, body, flags)
  local qos = (flags >> 1) & 3
  if qos == 3 then
    return nil, "mqtt: PUBLISH QoS 3 is not allowed"
  end
  add(fields, "mqtt.dup", (flags >> 3) & 1, 0)
  add(fields, "mqtt.qos", qos, 0)
  add(fields, "mqtt.retain", flags & 1, 0)
  local topic, pos = readstring(body, 1, "PUBLISH topic")
  if not topic then
    return nil, pos
  end
  add(fields, "mqtt.topic", topic, #topic + 2)
  if qos > 0 then
    if #body < pos + 1 then
      return nil, "mqtt: truncated PUBLISH packet id"
    end
    add(fields, "mqtt.packet_id", hexio.u16(body, pos), 2)
    pos = pos + 2
  end
  local payload = body:sub(pos)
  add(fields, "mqtt.payload", payload, #payload)
  add(fields, "mqtt.payload_length", #payload, 0)
  return fields
end

local function decodesubscribe(fields, body, flags, what, hasqos)
  if flags ~= 2 then
    return nil, string.format("mqtt: %s flags must be 0x2 (got 0x%x)", what, flags)
  end
  if #body < 3 then
    return nil, string.format("mqtt: truncated %s body (got %d bytes, need at least 3)", what, #body)
  end
  add(fields, "mqtt.packet_id", hexio.u16(body, 1), 2)
  local pos = 3
  local i = 0
  while pos <= #body do
    local filter
    filter, pos = readstring(body, pos, what .. " topic filter " .. i)
    if not filter then
      return nil, pos
    end
    if hasqos then
      local qos = hexio.u8(body, pos)
      if not qos then
        return nil, string.format("mqtt: truncated %s requested QoS", what)
      end
      pos = pos + 1
      if qos > 2 then
        return nil, string.format("mqtt: invalid %s requested QoS %d", what, qos)
      end
      add(fields, "mqtt.filter_" .. i, filter, #filter + 2)
      add(fields, "mqtt.qos_" .. i, qos, 1)
    else
      add(fields, "mqtt.filter_" .. i, filter, #filter + 2)
    end
    i = i + 1
  end
  if i == 0 then
    return nil, string.format("mqtt: %s must contain at least one topic filter", what)
  end
  return fields
end

local function decodeconnack(fields, body)
  if #body ~= 2 then
    return nil, string.format("mqtt: CONNACK body must be 2 bytes (got %d)", #body)
  end
  local ackflags = hexio.u8(body, 1)
  local rc = hexio.u8(body, 2)
  if ackflags & 254 ~= 0 then
    return nil, "mqtt: CONNACK reserved acknowledge flags are set"
  end
  add(fields, "mqtt.session_present", ackflags & 1, 1)
  add(fields, "mqtt.return_code", rc, 1)
  add(fields, "mqtt.return_name", returncodes[rc] or string.format("reserved return code %d", rc), 0)
  return fields
end

local function decodepacketid(fields, body, name)
  if #body ~= 2 then
    return nil, string.format("mqtt: %s body must be 2 bytes (got %d)", name, #body)
  end
  add(fields, "mqtt.packet_id", hexio.u16(body, 1), 2)
  return fields
end

function M.decode(buf)
  if type(buf) ~= "string" then
    return nil, "mqtt: payload is not a byte string"
  end
  if #buf < 2 then
    return nil, string.format("mqtt: payload too short for fixed header (got %d bytes, need 2)", #buf)
  end
  local b0 = hexio.u8(buf, 1)
  local ptype = b0 >> 4
  local flags = b0 & 15
  local remlen, vlen = readvarint(buf, 2)
  if not remlen then
    return nil, vlen
  end
  local bodystart = 2 + vlen
  local bodysize = #buf - bodystart + 1
  if bodysize ~= remlen then
    return nil, string.format("mqtt: remaining length %d does not match body size %d", remlen, bodysize)
  end
  local fields = {}
  add(fields, "mqtt.type", ptype, 1)
  add(fields, "mqtt.type_name", typenames[ptype] or string.format("unknown type %d", ptype), 0)
  add(fields, "mqtt.flags", flags, 1)
  add(fields, "mqtt.remaining_length", remlen, vlen)
  local body = buf:sub(bodystart)
  local name = typenames[ptype] or string.format("type %d", ptype)
  if ptype == 1 then
    return decodeconnect(fields, body)
  end
  if ptype == 2 then
    return decodeconnack(fields, body)
  end
  if ptype == 3 then
    return decodepublish(fields, body, flags)
  end
  if ptype == 4 or ptype == 5 or ptype == 7 or ptype == 11 then
    return decodepacketid(fields, body, name)
  end
  if ptype == 6 then
    if flags ~= 2 then
      return nil, string.format("mqtt: PUBREL flags must be 0x2 (got 0x%x)", flags)
    end
    return decodepacketid(fields, body, name)
  end
  if ptype == 8 then
    return decodesubscribe(fields, body, flags, name, true)
  end
  if ptype == 10 then
    return decodesubscribe(fields, body, flags, name, false)
  end
  if ptype == 9 then
    if #body < 3 then
      return nil, string.format("mqtt: truncated SUBACK body (got %d bytes, need at least 3)", #body)
    end
    add(fields, "mqtt.packet_id", hexio.u16(body, 1), 2)
    for i = 3, #body do
      local rc = hexio.u8(body, i)
      add(fields, "mqtt.return_code_" .. (i - 3), rc, 1)
      add(fields, "mqtt.return_name_" .. (i - 3), subacknames[rc] or string.format("reserved %d", rc), 0)
    end
    return fields
  end
  if ptype == 12 or ptype == 13 then
    if #body ~= 0 then
      return nil, string.format("mqtt: %s body must be empty (got %d bytes)", name, #body)
    end
    return fields
  end
  if ptype == 14 then
    if #body ~= 0 then
      return nil, string.format("mqtt: DISCONNECT body must be empty (got %d bytes)", #body)
    end
    return fields
  end
  add(fields, "mqtt.body", hexio.tohex(body), #body)
  return fields
end

return M
