local M = {}

local digits = {}
for i = 0, 9 do
  digits[string.char(48 + i)] = i
end
for i = 10, 15 do
  digits[string.char(87 + i)] = i
end

local letters = {}
for c, v in pairs(digits) do
  letters[v] = c
end

function M.fromhex(s)
  if type(s) ~= "string" then
    return nil, "hexio: fromhex expects a hex string"
  end
  local compact = s:gsub("[%s:]", "")
  if #compact % 2 ~= 0 then
    return nil, string.format("hexio: odd number of hex digits (%d)", #compact)
  end
  local lower = compact:lower()
  local out = {}
  for i = 1, #lower, 2 do
    local hi = digits[lower:sub(i, i)]
    local lo = digits[lower:sub(i + 1, i + 1)]
    if not hi or not lo then
      return nil, string.format("hexio: invalid hex digit at position %d", i)
    end
    out[#out + 1] = string.char(hi * 16 + lo)
  end
  return table.concat(out)
end

function M.tohex(b)
  if type(b) ~= "string" then
    return nil, "hexio: tohex expects a byte string"
  end
  local out = {}
  for i = 1, #b do
    local v = b:byte(i)
    out[i] = letters[math.floor(v / 16)] .. letters[v % 16]
  end
  return table.concat(out)
end

function M.u8(b, off)
  return b:byte(off)
end

function M.u16(b, off)
  return b:byte(off) * 256 + b:byte(off + 1)
end

function M.range(b, off, n)
  return b:sub(off, off + n - 1)
end

return M
