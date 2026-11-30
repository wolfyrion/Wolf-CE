-- A small LÖVE game for test/engine_games_gate.py: globals and a player
-- table Wolf CE must read by name, a frame counter the game moves, and a
-- line every 30 frames so the gate sees a change Wolf CE made.
money = 1234
affection = 7
hair_color = "auburn"
skin_tone = 0.5
has_key = true
wolf_marker = 31337
frames = 0
player = { skin_tone = 0.5, hair_color = "auburn", height = 1.75, money = 1234, name = "Wolf" }
inventory = { "key", "torch", "map" }

function love.load()
  io.stdout:setvbuf("line")
  print("LOVE_READY")
end

function love.update(dt)
  frames = frames + 1
  if frames % 30 == 0 then
    print(string.format("skin %.2f money %d has_key %s frames %d", player.skin_tone, money, tostring(has_key), frames))
  end
end

function love.draw()
  love.graphics.setColor(player.skin_tone, 0.4, 0.3)
  love.graphics.rectangle("fill", 100, 60, 120, 120)
end
