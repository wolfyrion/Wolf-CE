-- A trainer that paints its own window, the way community Lua trainers do:
-- no title bar, a gradient background drawn line by line, a header band, a
-- frame, cheats as painted rows with a round switch each, a bar that a
-- timer moves, and the window dragged by its header. Everything is drawn in
-- OnPaint on the form's Canvas; clicks are found by where the mouse is.
--
-- Run it from Table > Show Cheat Table Lua Script, or with Lua Studio.
-- It changes nothing in a game: the switches only flip.

local W, H = 360, 260
local form = createForm(false)
form.Caption = 'Painted trainer'
form.BorderStyle = bsNone
form.Width, form.Height = W, H
form.Position = poScreenCenter
form.Color = 0x201810

local cheats = {
  { name = 'Infinite health', key = 'F1', on = false },
  { name = 'Infinite ammo',   key = 'F2', on = true  },
  { name = 'No reload',       key = 'F3', on = false },
  { name = 'Super speed',     key = 'F4', on = false },
}
local rowTop, rowHeight = 64, 36
local progress = 0
paintedTrainerPaints = 0

local function rgb(r, g, b) return r + g * 256 + b * 65536 end   -- CE colors are BGR

local function paint(sender)
  local c = sender.Canvas
  paintedTrainerPaints = paintedTrainerPaints + 1
  -- The background: one line per row of pixels, dark blue to black.
  for y = 0, H - 1 do
    local t = y / (H - 1)
    c.Pen.Color = rgb(math.floor(16 * (1 - t)), math.floor(28 * (1 - t)), math.floor(60 * (1 - t)) + 12)
    c.line(0, y, W, y)
  end
  -- The header band and its title.
  c.Brush.Color = rgb(160, 24, 32)
  c.fillRect(0, 0, W, 44)
  c.Font.Color = rgb(255, 255, 255)
  c.Font.Size = 14
  c.Font.Style = '[fsBold]'
  c.textOut(14, 10, 'THE PACK +4')     -- text is drawn on the brush color: the header's
  c.Font.Size = 8
  c.Font.Style = '[]'
  local hint = 'drag here'
  c.textOut(W - c.getTextWidth(hint) - 14, 16, hint)
  -- The cheats: a name, its key and a round switch.
  for i, cheat in ipairs(cheats) do
    local y = rowTop + (i - 1) * rowHeight
    c.Brush.Color = (i % 2 == 0) and rgb(30, 34, 48) or rgb(24, 28, 40)
    c.fillRect(10, y, W - 10, y + rowHeight - 4)
    c.Font.Size = 10
    c.Font.Color = cheat.on and rgb(120, 230, 140) or rgb(210, 210, 220)
    c.textOut(22, y + 7, cheat.name)
    c.Font.Color = rgb(140, 150, 170)
    c.textOut(200, y + 7, cheat.key)
    -- The switch: a rounded track and a knob on the side that says on or off.
    c.Pen.Color = rgb(90, 96, 112)
    c.Brush.Color = cheat.on and rgb(40, 150, 70) or rgb(60, 64, 78)
    c.roundRect(W - 78, y + 6, W - 26, y + 26, 20, 20)
    c.Brush.Color = rgb(240, 240, 245)
    local knob = cheat.on and (W - 46) or (W - 76)
    c.ellipse(knob, y + 8, knob + 16, y + 24)
  end
  -- The bar a timer moves, and the frame around everything.
  local barTop = rowTop + #cheats * rowHeight + 8
  c.Brush.Color = rgb(40, 44, 60)
  c.fillRect(10, barTop, W - 10, barTop + 10)
  c.Brush.Color = rgb(200, 60, 70)
  c.fillRect(10, barTop, 10 + math.floor((W - 20) * progress / 100), barTop + 10)
  -- The frame: four lines, so nothing is filled.
  c.Pen.Color = rgb(160, 24, 32)
  c.Pen.Width = 2
  c.line(1, 1, W - 1, 1) c.line(W - 1, 1, W - 1, H - 1) c.line(W - 1, H - 1, 1, H - 1) c.line(1, H - 1, 1, 1)
  c.Pen.Width = 1
end
form.OnPaint = paint

-- Clicks: a switch flips its cheat; the header drags the window.
local dragging, grabX, grabY = false, 0, 0
form.OnMouseDown = function(sender, button, x, y)
  if button ~= mbLeft then return end
  if y < 44 then dragging, grabX, grabY = true, x, y return end
  local row = math.floor((y - rowTop) / rowHeight) + 1
  if cheats[row] and x >= W - 80 and y >= rowTop then
    cheats[row].on = not cheats[row].on
    sender.repaint()
  end
end
form.OnMouseMove = function(sender, x, y)
  if dragging then
    sender.Left = sender.Left + x - grabX
    sender.Top = sender.Top + y - grabY
  end
end
form.OnMouseUp = function() dragging = false end

local timer = createTimer(form)
timer.Interval = 50
timer.OnTimer = function()
  progress = (progress + 2) % 102
  form.repaint()
end

form.OnClose = function() timer.Enabled = false return caFree end
paintedTrainerForm = form
paintedTrainerCheats = cheats
form.show()
