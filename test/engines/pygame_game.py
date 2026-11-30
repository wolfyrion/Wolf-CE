# Wolf CE's Pygame test game (test/engine_games_gate.py): a window, a game
# loop, and module globals of each kind, one of them counting frames.
import os
import pygame

money = 1234
affection = 7
hair_color = "auburn"
skin_tone = 0.5
has_key = True
wolf_marker = 31337
frames = 0


def main():
    global frames
    pygame.init()
    screen = pygame.display.set_mode((320, 240))
    pygame.display.set_caption("Wolf CE test")
    clock = pygame.time.Clock()
    print("PYGAME_READY", os.getpid(), flush=True)
    # A copy (a new float object): skin_tone's own object is the one Wolf CE
    # changes in place.
    shown = skin_tone * 1.0
    while True:
        if skin_tone != shown:   # the game sees a change Wolf CE made
            shown = skin_tone * 1.0
            print("SKIN %.2f" % shown, flush=True)
        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                return
        frames += 1
        shade = int(skin_tone * 255) & 0xFF
        screen.fill((shade, 40, 40))
        pygame.display.flip()
        clock.tick(30)


if __name__ == "__main__":
    main()
