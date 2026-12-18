"""Procedural circuit-board backdrop for Plexar Vault (deterministic). Writes one SVG."""
import random, sys
random.seed(7)
W, H, G = 1920, 1200, 24  # routing grid
out = []
add = out.append
add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" preserveAspectRatio="xMidYMid slice">')
add('''<defs>
<radialGradient id="warm" cx="0.18" cy="0.22" r="0.55"><stop offset="0" stop-color="#ffb357" stop-opacity=".55"/><stop offset="1" stop-color="#ffb357" stop-opacity="0"/></radialGradient>
<radialGradient id="cool" cx="0.85" cy="0.78" r="0.6"><stop offset="0" stop-color="#3c8fe0" stop-opacity=".55"/><stop offset="1" stop-color="#3c8fe0" stop-opacity="0"/></radialGradient>
<radialGradient id="teal" cx="0.62" cy="0.18" r="0.45"><stop offset="0" stop-color="#2fc4a8" stop-opacity=".28"/><stop offset="1" stop-color="#2fc4a8" stop-opacity="0"/></radialGradient>
<linearGradient id="board" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0d1c22"/><stop offset=".55" stop-color="#0a1418"/><stop offset="1" stop-color="#0b1622"/></linearGradient>
</defs>''')
add(f'<rect width="{W}" height="{H}" fill="url(#board)"/>')
# copper traces: orthogonal + 45deg jogs
cols = ["#c8914a", "#d9a35a", "#b9824a", "#7fb3c9"]
def trace():
    x, y = random.randrange(0, W, G), random.randrange(0, H, G)
    pts = [(x, y)]
    d = random.choice([(1,0),(-1,0),(0,1),(0,-1)])
    for _ in range(random.randint(3, 9)):
        n = random.randint(2, 12)
        if random.random() < .35:  # 45-degree jog
            dx, dy = d
            jog = (dx or random.choice([-1,1]), dy or random.choice([-1,1]))
            x += jog[0]*G*2; y += jog[1]*G*2; pts.append((x, y))
        x += d[0]*G*n; y += d[1]*G*n; pts.append((x, y))
        d = random.choice([(d[1], d[0]), (-d[1], -d[0]), d])
    c = random.choice(cols); w = random.choice([2, 2, 3, 4])
    o = random.uniform(.35, .8)
    add(f'<polyline points="{" ".join(f"{a},{b}" for a,b in pts)}" fill="none" stroke="{c}" stroke-width="{w}" stroke-opacity="{o:.2f}" stroke-linejoin="round" stroke-linecap="round"/>')
    for (a, b) in (pts[0], pts[-1]):
        add(f'<circle cx="{a}" cy="{b}" r="{w+4}" fill="#0a1418" stroke="{c}" stroke-width="2" stroke-opacity="{o:.2f}"/>')
for _ in range(170): trace()
# chips
for _ in range(14):
    cw, ch = random.choice([(144,96),(96,96),(192,120),(72,48)])
    x, y = random.randrange(48, W-cw-48, G), random.randrange(48, H-ch-48, G)
    add(f'<rect x="{x}" y="{y}" width="{cw}" height="{ch}" rx="6" fill="#121a1f" stroke="#2b3a42" stroke-width="2"/>')
    for i in range(8, cw-4, 16):
        add(f'<rect x="{x+i}" y="{y-10}" width="6" height="10" fill="#c8914a" opacity=".7"/><rect x="{x+i}" y="{y+ch}" width="6" height="10" fill="#c8914a" opacity=".7"/>')
# vias
for _ in range(260):
    add(f'<circle cx="{random.randrange(0,W,G)}" cy="{random.randrange(0,H,G)}" r="3" fill="none" stroke="#d9a35a" stroke-opacity=".45" stroke-width="1.5"/>')
add(f'<rect width="{W}" height="{H}" fill="url(#warm)"/><rect width="{W}" height="{H}" fill="url(#cool)"/><rect width="{W}" height="{H}" fill="url(#teal)"/>')
add('</svg>')
open(sys.argv[1], "w").write("\n".join(out))
