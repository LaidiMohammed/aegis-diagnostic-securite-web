"""Génère le décor vectoriel de l'app : constellation réseau sur fond encre (SVG).
Déterministe (seed) — fichier léger, cohérent avec la palette papier/encre/accent."""
import math
import random

W, H = 1600, 900
random.seed(42)

# Points jittered sur une grille (meilleure répartition qu'un random pur)
pts = []
cols, rows = 9, 6
cell_w, cell_h = W / cols, H / rows
for r in range(rows):
    for c in range(cols):
        jitter_x = random.uniform(0.2, 0.8) * cell_w
        jitter_y = random.uniform(0.2, 0.8) * cell_h
        # trous volontaires pour le côté organique
        if random.random() < 0.18:
            continue
        pts.append((c * cell_w + jitter_x, r * cell_h + jitter_y))

# Trous supplémentaires à gauche (zone calme pour la lisibilité)
pts = [p for p in pts if not (p[0] < W * 0.30 and random.random() < 0.55)]

# Arêtes entre points proches
edges = []
for i, (x1, y1) in enumerate(pts):
    for j in range(i + 1, len(pts)):
        x2, y2 = pts[j]
        d = math.hypot(x2 - x1, y2 - y1)
        if d < 260 and random.random() < 0.75:
            edges.append((x1, y1, x2, y2))

# Nœuds accent (3) — positions choisies pour l'équilibre
accent_idx = sorted(random.sample(range(len(pts)), 3))

lines: list[str] = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1600 900" role="img" aria-label="Constellation réseau abstraite">']
lines.append('<rect width="1600" height="900" fill="#0E1621"/>')

# Trame de points discrète (acier)
for gx in range(20, W, 40):
    for gy in range(20, H, 40):
        lines.append(f'<circle cx="{gx}" cy="{gy}" r="1.1" fill="#8FA9C9" opacity="0.07"/>')

# Arcs topographiques (bas-droite), très discrets
for k, rr in enumerate((140, 260, 380, 520)):
    lines.append(
        f'<circle cx="1810" cy="1120" r="{rr}" fill="none" stroke="#7C97B8" stroke-width="1.4" opacity="0.10"/>'
    )

for x1, y1, x2, y2 in edges:
    lines.append(
        f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="#6E8AB0" stroke-width="1.1" opacity="0.22"/>'
    )

for i, (x, y) in enumerate(pts):
    if i in accent_idx:
        lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="9" fill="none" stroke="#FF7A52" stroke-width="1.6" opacity="0.9"/>')
        lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.6" fill="#FF7A52"/>')
    else:
        r = random.uniform(2.0, 3.2)
        lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r:.1f}" fill="#C9D6EC" opacity="0.62"/>')

lines.append('</svg>')

with open(r"C:\Users\pc\Documents\COM\si project\projetsi2\dashboard\public\images\ops-mesh.svg", "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))
print("ops-mesh.svg écrit —", len(pts), "nœuds,", len(edges), "arêtes")
