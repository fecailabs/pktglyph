local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local files = {
  "hexiotest.lua",
  "rendertest.lua",
  "modbustest.lua",
  "mqtttest.lua",
  "coaptest.lua",
  "clitest.lua",
}
local total, failed, ran = 0, 0, 0
for _, f in ipairs(files) do
  local before = _G.PKTGLYPH_TEST_ASSERTS or 0
  local ok, err = pcall(dofile, here .. f)
  local after = _G.PKTGLYPH_TEST_ASSERTS or 0
  total = total + (after - before)
  if ok then
    ran = ran + 1
  else
    failed = failed + 1
    print(string.format("FAIL %s: %s", f, tostring(err)))
  end
end
if failed > 0 then
  print(string.format("runtests: %d of %d test files failed, %d assertions passed", failed, #files, total))
  os.exit(1)
end
print(string.format("runtests: %d test files, %d assertions, all green", #files, total))
os.exit(0)
