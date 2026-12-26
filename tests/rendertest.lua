local here = (arg and arg[0] or ""):match("(.*/)") or "./"
local h = dofile(here .. "helper.lua")
package.path = here .. "../lib/?.lua;" .. package.path
local render = require "render"

local fields = {
  { name = "mbtcp.transaction_id", value = 1, size = 2 },
  { name = "mqtt.payload", value = "21.5", size = 4 },
}

local line1 = "mbtcp.transaction_id" .. string.rep(" ", 6) .. " " .. "1" .. string.rep(" ", 39) .. " " .. "2"
local line2 = "mqtt.payload" .. string.rep(" ", 14) .. " " .. '"21.5"' .. string.rep(" ", 34) .. " " .. "4"
h.eq(render.text(fields), line1 .. "\n" .. line2, "text layout stable")

local expected_json = '[\n'
  .. '  {"name": "mbtcp.transaction_id", "value": 1, "size": 2},\n'
  .. '  {"name": "mqtt.payload", "value": "21.5", "size": 4}\n'
  .. ']'
h.eq(render.json(fields), expected_json, "json layout stable")

h.eq(render.json({}), "[]", "json empty table")

local weird = {
  { name = "mqtt.payload", value = 'a"b\nc', size = 5 },
  { name = "mqtt.dup", value = false, size = 0 },
  { name = "coap.rtt", value = 1.5, size = 4 },
}
local wtext = render.text(weird)
h.contains(wtext, '"a\\"b\\nc"', "text escapes quote and newline")
h.contains(wtext, "false", "boolean rendered plainly")
h.contains(wtext, "1.5", "float rendered via %g")
local wjson = render.json(weird)
h.contains(wjson, '"value": "a\\"b\\nc"', "json escapes quote and newline")
h.contains(wjson, '"value": false', "json boolean")
h.contains(wjson, '"value": 1.5', "json float")

h.done("rendertest")
