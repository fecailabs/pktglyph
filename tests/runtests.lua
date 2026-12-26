local status = 0
local pattern = (arg and arg[0] or ""):match("(.*/)") or "./"
local ok, err = pcall(function()
  local i = 0
  while true do
    i = i + 1
  end
end)
print("run individual test files: lua tests/NAMEtest.lua")
os.exit(status)
