local M = { passed = 0 }

local function show(v)
  if type(v) == "string" then
    return string.format("%q", v)
  end
  return tostring(v)
end

function M.check(cond, label)
  if not cond then
    error("assert failed: " .. label, 0)
  end
  M.passed = M.passed + 1
end

function M.eq(actual, expected, label)
  if actual ~= expected then
    error(string.format("assert failed: %s: expected %s, got %s", label, show(expected), show(actual)), 0)
  end
  M.passed = M.passed + 1
end

function M.contains(s, sub, label)
  if type(s) ~= "string" or not s:find(sub, 1, true) then
    error(string.format("assert failed: %s: %s does not contain %s", label, show(s), show(sub)), 0)
  end
  M.passed = M.passed + 1
end

function M.absent(s, sub, label)
  if type(s) == "string" and s:find(sub, 1, true) then
    error(string.format("assert failed: %s: %s must not contain %s", label, show(s), show(sub)), 0)
  end
  M.passed = M.passed + 1
end

function M.nilerr(value, err, pat, label)
  if value ~= nil then
    error(string.format("assert failed: %s: expected nil, got %s", label, show(value)), 0)
  end
  if type(err) ~= "string" or not err:find(pat, 1, true) then
    error(string.format("assert failed: %s: expected error containing %s, got %s", label, show(pat), show(err)), 0)
  end
  M.passed = M.passed + 1
end

function M.field(fields, name, label)
  for _, f in ipairs(fields) do
    if f.name == name then
      M.passed = M.passed + 1
      return f.value
    end
  end
  error("assert failed: " .. label .. ": no field named " .. name, 0)
end

function M.sequence(fields)
  local parts = {}
  for i, f in ipairs(fields) do
    parts[i] = f.name .. "=" .. tostring(f.value)
  end
  return table.concat(parts, ";")
end

function M.done(name)
  _G.PKTGLYPH_TEST_ASSERTS = (_G.PKTGLYPH_TEST_ASSERTS or 0) + M.passed
  print(string.format("PASS %s (%d assertions)", name, M.passed))
end

return M
