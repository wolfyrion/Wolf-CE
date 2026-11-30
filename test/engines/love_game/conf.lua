-- test/engine_games_gate.py's LÖVE game: a small window, no audio.
function love.conf(t)
  t.window.title = "The Wolf's Den"
  t.window.width = 320
  t.window.height = 240
  t.modules.audio = false
  t.modules.sound = false
end
