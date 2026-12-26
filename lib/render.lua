local render = {}

local function escape_text(s)
  local out = s:gsub("\\", "\\\\")
  out = out:gsub('"', '\\"')
  out = out:gsub("\n", "\\n")
  out = out:gsub("\t", "\\t")
  out = out:gsub("\r", "\\r")
  out = out:gsub("%c", function(c)
    return string.format("\\x%02x", c:byte())
  end)
  return out
end

local function escape_json(s)
  local out = s:gsub("\\", "\\\\")
  out = out:gsub('"', '\\"')
  out = out:gsub("\n", "\\n")
  out = out:gsub("\t", "\\t")
  out = out:gsub("\r", "\\r")
  out = out:gsub("%c", function(c)
    return string.format("\\u%04x", c:byte())
  end)
  return out
end

local function valuestr(v, escape)
  local t = type(v)
  if t == "string" then
    return '"' .. escape(v) .. '"'
  end
  if t == "number" and math.type(v) == "integer" then
    return string.format("%d", v)
  end
  if t == "number" then
    return string.format("%g", v)
  end
  return tostring(v)
end

function render.text(fields)
  local lines = {}
  for i, f in ipairs(fields) do
    lines[i] = string.format("%-26s %-40s %d", f.name, valuestr(f.value, escape_text), f.size)
  end
  return table.concat(lines, "\n")
end

function render.json(fields)
  local parts = {}
  for i, f in ipairs(fields) do
    parts[i] = string.format('  {"name": "%s", "value": %s, "size": %d}',
      escape_json(f.name), valuestr(f.value, escape_json), f.size)
  end
  if #parts == 0 then
    return "[]"
  end
  return "[\n" .. table.concat(parts, ",\n") .. "\n]"
end

return render
