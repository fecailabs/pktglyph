local hexio = require "hexio"

local M = {
  name = "modbus",
  desc = "Modbus/TCP: MBAP header, PDU function codes 1-6, 15, 16 and exception responses",
  coverage = "MBAP header fields; functions 1, 2, 3, 4, 5, 6, 15, 16 request and response forms; exception codes 0x80+ mapped to messages; read direction inferred from PDU length",
}

local fcnames = {
  [1] = "read coils",
  [2] = "read discrete inputs",
  [3] = "read holding registers",
  [4] = "read input registers",
  [5] = "write single coil",
  [6] = "write single register",
  [15] = "write multiple coils",
  [16] = "write multiple registers",
}

local exceptions = {
  [1] = "illegal function",
  [2] = "illegal data address",
  [3] = "illegal data value",
  [4] = "server device failure",
  [5] = "acknowledge",
  [6] = "server device busy",
  [8] = "memory parity error",
  [10] = "gateway path unavailable",
  [11] = "gateway target device failed to respond",
}

local readlimits = { [1] = 2000, [2] = 2000, [3] = 125, [4] = 125 }
local writelimits = { [15] = 1968, [16] = 123 }

local function add(fields, name, value, size)
  fields[#fields + 1] = { name = name, value = value, size = size }
end

function M.decode(buf)
  if type(buf) ~= "string" then
    return nil, "modbus: payload is not a byte string"
  end
  if #buf < 8 then
    return nil, string.format("modbus: payload too short for MBAP header and function code (got %d bytes, need 8)", #buf)
  end
  local tid = hexio.u16(buf, 1)
  local pid = hexio.u16(buf, 3)
  local plen = hexio.u16(buf, 5)
  local uid = hexio.u8(buf, 7)
  local fc = hexio.u8(buf, 8)
  if pid ~= 0 then
    return nil, string.format("modbus: protocol id %d is not modbus (must be 0)", pid)
  end
  local body = #buf - 6
  if plen < 2 then
    return nil, string.format("modbus: MBAP length %d is smaller than unit id plus function code", plen)
  end
  if plen ~= body then
    return nil, string.format("modbus: MBAP length %d does not match payload size (unit id plus PDU is %d bytes)", plen, body)
  end
  local fields = {}
  add(fields, "mbtcp.transaction_id", tid, 2)
  add(fields, "mbtcp.protocol_id", pid, 2)
  add(fields, "mbtcp.length", plen, 2)
  add(fields, "mbtcp.unit_id", uid, 1)
  add(fields, "mbtcp.function_code", fc, 1)
  local pdu = buf:sub(8)
  local n = #pdu
  if fc >= 0x80 then
    local base = fc - 0x80
    local fname = fcnames[base] or string.format("function %d", base)
    add(fields, "mbtcp.function_name", "exception: " .. fname, 0)
    if n < 2 then
      return nil, "modbus: truncated exception PDU (exception code byte missing)"
    end
    local ec = hexio.u8(pdu, 2)
    add(fields, "mbtcp.exception_code", ec, 1)
    add(fields, "mbtcp.exception_message", exceptions[ec] or string.format("reserved exception code %d", ec), 0)
    if n > 2 then
      return nil, string.format("modbus: %d trailing bytes after exception PDU", n - 2)
    end
    return fields
  end
  local fname = fcnames[fc]
  if not fname then
    add(fields, "mbtcp.function_name", string.format("unknown function code %d", fc), 0)
    add(fields, "mbtcp.raw_data", hexio.tohex(pdu), n)
    return fields
  end
  add(fields, "mbtcp.function_name", fname, 0)
  if fc >= 1 and fc <= 4 then
    if n == 5 then
      local addr = hexio.u16(pdu, 2)
      local qty = hexio.u16(pdu, 4)
      if qty < 1 or qty > readlimits[fc] then
        return nil, string.format("modbus: %s request quantity %d out of range 1-%d", fname, qty, readlimits[fc])
      end
      add(fields, "mbtcp.starting_address", addr, 2)
      add(fields, "mbtcp.quantity", qty, 2)
      return fields
    end
    if n < 2 then
      return nil, "modbus: truncated read response (byte count byte missing)"
    end
    local bc = hexio.u8(pdu, 2)
    if n ~= 2 + bc then
      return nil, string.format("modbus: %s response byte count %d does not match PDU size %d", fname, bc, n)
    end
    add(fields, "mbtcp.byte_count", bc, 1)
    if fc <= 2 then
      add(fields, "mbtcp.coil_count", bc * 8, 0)
      add(fields, "mbtcp.coil_bytes", hexio.tohex(pdu:sub(3)), bc)
      for i = 0, bc * 8 - 1 do
        local byte = hexio.u8(pdu, 3 + i // 8)
        add(fields, "mbtcp.coil_" .. i, (byte >> (i % 8)) & 1, 0)
      end
      return fields
    end
    if bc % 2 ~= 0 then
      return nil, string.format("modbus: %s response byte count %d is not a multiple of two", fname, bc)
    end
    add(fields, "mbtcp.register_count", bc // 2, 0)
    for i = 0, bc // 2 - 1 do
      add(fields, "mbtcp.register_" .. i, hexio.u16(pdu, 3 + i * 2), 2)
    end
    return fields
  end
  if fc == 5 or fc == 6 then
    if n ~= 5 then
      return nil, string.format("modbus: %s PDU must be 5 bytes (got %d)", fname, n)
    end
    add(fields, "mbtcp.address", hexio.u16(pdu, 2), 2)
    local value = hexio.u16(pdu, 4)
    if fc == 5 then
      local state = "invalid coil value 0x" .. hexio.tohex(pdu:sub(5, 6))
      if value == 0 then
        state = "off"
      end
      if value == 0xFF00 then
        state = "on"
      end
      add(fields, "mbtcp.coil_value", value, 2)
      add(fields, "mbtcp.coil_state", state, 0)
    else
      add(fields, "mbtcp.register_value", value, 2)
    end
    return fields
  end
  if fc == 15 or fc == 16 then
    if n == 5 then
      add(fields, "mbtcp.starting_address", hexio.u16(pdu, 2), 2)
      add(fields, "mbtcp.quantity", hexio.u16(pdu, 4), 2)
      return fields
    end
    if n < 6 then
      return nil, string.format("modbus: truncated %s request (need at least 6 PDU bytes, got %d)", fname, n)
    end
    local qty = hexio.u16(pdu, 4)
    local bc = hexio.u8(pdu, 6)
    if qty < 1 or qty > writelimits[fc] then
      return nil, string.format("modbus: %s request quantity %d out of range 1-%d", fname, qty, writelimits[fc])
    end
    local want = fc == 16 and qty * 2 or (qty + 7) // 8
    if bc ~= want then
      return nil, string.format("modbus: %s request byte count %d does not match quantity %d (expected %d)", fname, bc, qty, want)
    end
    if n ~= 6 + bc then
      return nil, string.format("modbus: %s request data truncated (expected %d PDU bytes, got %d)", fname, 6 + bc, n)
    end
    add(fields, "mbtcp.starting_address", hexio.u16(pdu, 2), 2)
    add(fields, "mbtcp.quantity", qty, 2)
    add(fields, "mbtcp.byte_count", bc, 1)
    if fc == 16 then
      for i = 0, qty - 1 do
        add(fields, "mbtcp.register_" .. i, hexio.u16(pdu, 7 + i * 2), 2)
      end
    else
      add(fields, "mbtcp.coil_bytes", hexio.tohex(pdu:sub(7)), bc)
    end
    return fields
  end
  return fields
end

return M
