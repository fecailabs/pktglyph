local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local h = dofile(here .. "helper.lua")
local bin = "lua5.4 '" .. here .. "../bin/pktglyph'"

local function run(args)
  local out = os.tmpname()
  local ok, kind, code = os.execute(bin .. " " .. args .. " > '" .. out .. "' 2>&1")
  local fh = io.open(out, "r")
  local data = ""
  if fh then
    data = fh:read("*a")
    fh:close()
    os.remove(out)
  end
  return ok == true, code, data
end

local ok, code, out = run("list")
h.check(ok, "list exits zero")
h.contains(out, "modbus", "list shows modbus")
h.contains(out, "mqtt", "list shows mqtt")
h.contains(out, "coap", "list shows coap")
h.contains(out, "3 dissectors loaded", "list shows dissector count")
h.contains(out, "coverage:", "list shows coverage section")

ok, code, out = run("decode -p modbus -x 0001000000060103006b0003")
h.check(ok, "decode hex exits zero")
h.contains(out, "mbtcp.transaction_id", "decode shows header field")
h.contains(out, "107", "decode shows starting address")
h.contains(out, "read holding registers", "decode shows function name")

ok, code, out = run("decode -p modbus -x 0001000000060103006b0003 --json")
h.check(ok, "decode json exits zero")
h.contains(out, '"name": "mbtcp.transaction_id"', "json shows field name")
h.contains(out, '"value": 107', "json shows field value")

ok, code, out = run("decode -p nope -x 00")
h.check(not ok, "unknown dissector exits nonzero")
h.contains(out, "unknown dissector nope", "unknown dissector message")

ok, code, out = run("decode -p mqtt -x 30ffffffff00")
h.check(not ok, "bad frame exits nonzero")
h.contains(out, "remaining length varint exceeds 4 bytes", "bad varint message on stderr")

local listfile = os.tmpname()
local fh = io.open(listfile, "w")
fh:write("0001000000060103006b0003\n")
fh:write("zz\n")
fh:write("000100000003018302\n")
fh:write("\n")
fh:close()
ok, code, out = run("decode -p modbus -f '" .. listfile .. "'")
h.check(not ok, "frame file with bad line exits nonzero")
h.contains(out, "line 2", "bad line number reported")
h.contains(out, "invalid hex digit", "bad line hex error reported")
h.contains(out, "read holding registers", "first frame still decoded")
h.contains(out, "illegal data address", "frames after bad line still decoded")
h.contains(out, "1 of 3 frames failed to decode", "failure summary counts bad frames")
os.remove(listfile)

ok, code, out = run("list >/dev/null; printf '0001000000060103006b0003\\n' | " .. bin .. " decode -p modbus -f -")
h.check(ok, "stdin decode exits zero")
h.contains(out, "mbtcp.starting_address", "stdin frame decoded")

ok, code, out = run("demo")
h.check(ok, "demo exits zero")
h.contains(out, "demo: 12 fixture frames decoded clean", "demo summary line")
h.contains(out, "GET sensors with extended delta option and payload", "demo includes coap frame")
h.absent(out, "pktglyph: ", "demo prints no errors")

h.done("clitest")
