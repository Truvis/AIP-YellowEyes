#!/usr/bin/env python3
"""Checks the logo files against what they are meant to say. It reads files and never writes one.

    python3 -I branding/tools/check_logo.py               # checks the folder above tools/
    python3 -I branding/tools/check_logo.py --dir DIR     # checks DIR
    python3 -I branding/tools/check_logo.py --self-test   # proves that each kind of check can fail

Exit status: 0 when every check passed, 1 when at least one failed, 2 when a file could not be read.

What is checked:
  1. The bird is built as designed. This is read from the numbers in each SVG file: the eye is a circle
     inside the head with the pupil at its centre, each in its stated proportion to the tile; the band
     begins and ends on the circle of the eye, on a tangent at both places, and its tip lies inside the
     head; the parts are painted in the order that hides the base of the bill under the head; the bill
     points to the right.
  2. Yellow is the eye and its band and nothing else. This is read twice: from the colours of each SVG
     file, and from the pixels of each PNG file and of each picture inside favicon.ico, where every
     yellow pixel has to lie in the box around eye and band and about the right number has to be there.
  3. Each bitmap shows the bird where its drawing has it: at up to fifteen places the pixel has the
     colour of the part that belongs there (the pupil dark, the ring around it yellow, the front
     off-white, the tile slate blue, and so on).
  4. The foot of the social preview spells the name in 8-bit ASCII, read from the squares of the drawing
     and again from the pixels of the bitmap.
  5. Every SVG file is self-contained: shapes only. No text element (it would need a font on the reader's
     machine), no picture, script or style, and no link to anywhere. That includes the sheet behind
     preview.png, which is no logo file and is checked for this alone.
  6. Only the colours of the palette are used, and the colours that end up next to each other keep the
     contrast written down in section 1.
  7. The bitmaps have the sizes that the places they go to ask for.

This file shares no code and no constant with make_logo.py, on purpose. What the logo should say is
written down here a second time, so that a slip in one of the two files shows up as a failed check and
not as a wrong logo that both files agree on. A rename or a change to the drawing therefore means
editing section 1 of both.

Needs: Python 3 with Pillow.
"""
import argparse
import math
import os
import re
import sys
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw

# ---------------------------------------------------------------------------------------------------------
# 1. What the files are expected to say.
# ---------------------------------------------------------------------------------------------------------

NAME = 'yelloweye'   # what the row of squares along the foot of the social preview has to spell

# The palette of the logo.
INK, PAPER, SEA, EYE, MUTED, SOFT = '#0B2230', '#F4EFE6', '#3D7E9A', '#FFC629', '#1E465C', '#9FB3BF'
# Two colours that are not part of the logo: the pages it lands on. NIGHT is the near black of a dark theme.
WHITE, NIGHT = '#FFFFFF', '#0D1117'

# The measures of the bird. The unit is one sixteenth of the side of the tile, and (0, 0) is the upper
# left corner of the tile, with x to the right and y downward. The bird looks to the right.
UNITS = 16
CORNER = 0.22                    # corner radius of the tile as a part of its side
HEAD_AT, HEAD_R = (7.2, 6.0), 3.9
EYE_AT, EYE_R = (8.5, 5.5), 1.5
PUPIL_R = 0.62
# The box around everything yellow, eye and band together: left, top, right, bottom.
YELLOW_BOX = (3.75, 4.0, 10.0, 7.0)
# The area of everything yellow (eye and band, without the pupil) in square units. Measured once from the
# design by counting sample points on a fine grid: 9.158. A bitmap is held to it within the bounds below,
# which are wide because at 16 pixels the whole figure is about nine pixels and their edges are blended.
YELLOW_AREA = 9.16
YELLOW_LEAST, YELLOW_MOST = 0.6, 1.3   # the count of yellow pixels as a part of what the area predicts

# The parts of the bird, by the class each carries in the SVG files, with the colour each has to have, in
# the order they have to be painted. The order matters: the head covers the base of the bill and the
# upper corner of the front, and the pupil lies on the eye.
PARTS = [('tile', SEA), ('body', INK), ('front', PAPER), ('bill', PAPER), ('head', INK), ('band', EYE),
         ('eye', EYE), ('pupil', INK)]

# Places in the picture, in units, and the colour a bitmap has to show at each. The last number is the
# smallest tile, in pixels, at which the place is tested: the band is thinner than a pixel in the
# 16 pixel icon, so there it is left to the count of yellow pixels.
PROBES = [
    ('the pupil', (8.5, 5.5), INK, 16),
    ('the eye, right of the pupil', (9.56, 5.5), EYE, 16),
    ('the eye, above the pupil', (8.5, 4.44), EYE, 16),
    ('the eye, below the pupil', (8.5, 6.56), EYE, 16),
    ('the eye, left of the pupil', (7.44, 5.5), EYE, 16),
    ('the band', (6.0, 4.9), EYE, 32),
    ('the crown of the head', (7.2, 3.0), INK, 16),
    ('the cheek', (7.2, 8.6), INK, 16),
    ('the back', (4.5, 12.0), INK, 16),
    ('the front', (10.5, 13.0), PAPER, 16),
    ('the bill', (12.5, 6.75), PAPER, 16),
    ('the tile, left of the bird', (1.2, 9.0), SEA, 16),
    ('the tile, right of the bird', (14.8, 10.0), SEA, 16),
    ('the tile, above the bird', (8.0, 0.8), SEA, 16),
]

# The SVG files. "kind" says what the file has to contain: the bird on its tile, or the bird in one
# colour. "colours" are the fills and outlines it may use, "corner" the corner radius of its tile,
# "letters" the colours its outlined text has to have, and "foot" that it carries the row of squares.
BIRD = {SEA, INK, PAPER, EYE}
SVG_FILES = {
    'mark.svg': {'kind': 'tile', 'colours': BIRD, 'corner': CORNER},
    'mark-mono.svg': {'kind': 'mono', 'colours': {'currentColor'}},
    'logo-light.svg': {'kind': 'tile', 'colours': BIRD, 'corner': CORNER, 'letters': {INK}},
    'logo-dark.svg': {'kind': 'tile', 'colours': BIRD, 'corner': CORNER, 'letters': {PAPER}},
    'social-preview.svg': {'kind': 'tile', 'colours': BIRD | {MUTED, SOFT}, 'corner': CORNER,
                           'letters': {PAPER, SOFT}, 'foot': True},
    'png/sources/avatar-512.svg': {'kind': 'tile', 'colours': BIRD, 'corner': 0},
}
# SVG files that ship in the folder without being logo files. Nothing about the bird is asked of them,
# but they too must be well-formed and must not point outside themselves.
OTHER_SVG = ('png/sources/preview.svg',)
ICON_SIZES = (16, 32, 48, 64, 128, 256)

# The bitmaps: the drawing each one was rendered from, the size in pixels where a place prescribes one
# or else how many pixels one unit of the drawing has to be ("scale"), and the colour that shows through
# where a pixel is transparent (the page the file is meant for).
#   social-preview.png: GitHub asks for PNG, JPG or GIF under 1 MB and recommends 1280 by 640 pixels.
PNG_FILES = {
    'social-preview.png': {'source': 'social-preview.svg', 'size': (1280, 640), 'max_bytes': 1_000_000,
                           'back': INK, 'foot': True},
    'png/avatar-512.png': {'source': 'png/sources/avatar-512.svg', 'size': (512, 512), 'back': SEA},
    'png/logo-light.png': {'source': 'logo-light.svg', 'scale': 3, 'back': WHITE},
    'png/logo-dark.png': {'source': 'logo-dark.svg', 'scale': 3, 'back': NIGHT},
}
for _side in ICON_SIZES:
    PNG_FILES[f'png/icon-{_side}.png'] = {'source': 'mark.svg', 'size': (_side, _side), 'back': WHITE}
FAVICON = ('favicon.ico', (16, 32, 48))   # the file and the sizes of the pictures it must hold

# Colours that end up next to each other, with the least contrast each pair must keep. 3 to 1 is what
# WCAG 2.2 asks of graphical objects (success criterion 1.4.11) and of large text (1.4.3); 4.5 to 1 is
# what 1.4.3 asks of other text. A logo is exempt from 1.4.3, so these are a bar set here, not a duty.
CONTRAST = [
    (INK, SEA, 3.0, 'head and back of the bird on the tile, and the tile on the social preview'),
    (PAPER, SEA, 3.0, 'front and bill of the bird on the tile'),
    (EYE, INK, 3.0, 'the eye and its band on the head, and the pupil in the eye'),
    (SEA, WHITE, 3.0, 'the tile on a white page'),
    (SEA, NIGHT, 3.0, 'the tile on a near-black page'),
    (INK, WHITE, 4.5, 'the letters on a white page'),
    (PAPER, NIGHT, 4.5, 'the letters on a near-black page'),
    (PAPER, INK, 4.5, 'the letters on the social preview'),
    (SOFT, INK, 4.5, 'the tagline on the social preview'),
]

# ---------------------------------------------------------------------------------------------------------
# 2. Collecting results.
# ---------------------------------------------------------------------------------------------------------


class Report:
    """The outcome of every check, in the order the checks ran. Each line has a kind (a short key such as
    "svg.eye"), which is what the self-test looks for when it expects a particular check to fail."""

    def __init__(self):
        self.lines = []   # (passed, kind, text) for every check, in the order they ran

    def add(self, ok, kind, text):
        """Records one check: whether it passed, its kind, and one line that says what was found."""
        self.lines.append((bool(ok), kind, text))

    def failed_kinds(self):
        """The kinds of all checks that failed."""
        return {kind for ok, kind, _ in self.lines if not ok}

    def show(self):
        """Prints every line and the totals. Returns the number of failed checks."""
        for ok, kind, text in self.lines:
            print(f'{"PASS" if ok else "FAIL"}  {kind:<19} {text}')
        failed = sum(1 for ok, _, _ in self.lines if not ok)
        print(f'{len(self.lines) - failed} passed, {failed} failed')
        return failed


# ---------------------------------------------------------------------------------------------------------
# 3. Small tools: colours, distances, and the row of squares.
# ---------------------------------------------------------------------------------------------------------


def rgb(colour):
    """'#RRGGBB' as three numbers from 0 to 255."""
    return tuple(int(colour[i:i + 2], 16) for i in (1, 3, 5))


def nearest_colour(pixel, candidates):
    """The colour of candidates that a pixel is closest to, by straight distance between the three
    channels. A pixel on the edge of a shape is a blend of two colours; it goes to whichever is nearer."""
    return min(candidates, key=lambda colour: sum((pixel[i] - rgb(colour)[i]) ** 2 for i in range(3)))


def distance(one, other):
    """Straight-line distance between two points."""
    return math.hypot(one[0] - other[0], one[1] - other[1])


def read_squares(squares, bit_of):
    """The text spelled by a row of squares.

    squares are dictionaries with x, y, width and height, in any order. bit_of(square) answers 1 or 0 for
    one square, or raises ValueError. The squares have to be equal and on one line. Within a byte they
    are one short gap apart, and a longer gap separates two bytes; every byte has to have eight squares,
    most significant bit first, and has to be a printable ASCII character."""
    row = sorted(squares, key=lambda s: s['x'])
    if not row:
        raise ValueError('no squares')
    first = row[0]
    if any(s['width'] != first['width'] or s['height'] != first['width'] or s['y'] != first['y'] for s in row):
        raise ValueError('the squares are not equal squares on one line')
    gaps = [b['x'] - (a['x'] + a['width']) for a, b in zip(row, row[1:])]
    if not gaps:
        raise ValueError('a single square is no byte')
    short = min(gaps)
    if short <= 0:
        raise ValueError('two squares touch or overlap')
    groups, group = [], [row[0]]
    for square, gap in zip(row[1:], gaps):
        if gap > 1.5 * short:      # a gap half as long again as the shortest starts a new byte
            groups.append(group)
            group = []
        group.append(square)
    groups.append(group)
    text = ''
    for index, group in enumerate(groups):
        if len(group) != 8:
            raise ValueError(f'byte {index + 1} has {len(group)} squares, expected 8')
        value = 0
        for square in group:
            value = value * 2 + bit_of(square)
        if not 32 <= value < 127:
            raise ValueError(f'byte {index + 1} is {value}, which is no printable ASCII character')
        text += chr(value)
    return text


# ---------------------------------------------------------------------------------------------------------
# 4. The SVG files.
# ---------------------------------------------------------------------------------------------------------

NS = '{http://www.w3.org/2000/svg}'
ALLOWED_TAGS = {'svg', 'title', 'desc', 'g', 'path', 'rect', 'circle'}
ALLOWED_ATTRIBUTES = {'width', 'height', 'viewBox', 'role', 'aria-labelledby', 'id', 'class', 'fill', 'd', 'x', 'y',
                      'cx', 'cy', 'r', 'stroke', 'stroke-width', 'stroke-linejoin', 'fill-rule'}
# The exact shape of the paths that are measured. N is one number.
N = r'(-?\d+(?:\.\d+)?)'
BAND_PATH = re.compile(rf'^M{N},{N} Q{N},{N} {N},{N} Q{N},{N} {N},{N} Z$')
# The tile: a square, with plain corners or with a quarter circle at each ("0 0 1": small arc, clockwise).
# It has to be a path. A rect with an rx attribute looks the same in most programs, but CairoSVG 2.7.1
# draws the corners of such a rect flatter than a circle, so the picture would depend on the renderer.
TILE_SQUARE = re.compile(rf'^M{N},{N} H{N} V{N} H{N} Z$')
TILE_ROUND = re.compile(rf'^M{N},{N} H{N} A{N},{N} 0 0 1 {N},{N} V{N} A{N},{N} 0 0 1 {N},{N} '
                        rf'H{N} A{N},{N} 0 0 1 {N},{N} V{N} A{N},{N} 0 0 1 {N},{N} Z$')
BILL_PATH = re.compile(rf'^M{N},{N} L{N},{N} L{N},{N} Z$')
# The head of the one-colour mark: a circle as two half circles, then the hole. The hole is the band
# (two curves) closed by an arc of the eye that takes the long way round ("0 1 0": large arc, anticlockwise).
MONO_HEAD_PATH = re.compile(rf'^M{N},{N} A{N},{N} 0 1 0 {N},{N} A{N},{N} 0 1 0 {N},{N} Z '
                            rf'M{N},{N} Q{N},{N} {N},{N} Q{N},{N} {N},{N} A{N},{N} 0 1 0 {N},{N} Z$')


def points(match):
    """The numbers a path pattern caught, as (x, y) pairs."""
    values = [float(v) for v in match.groups()]
    return list(zip(values[0::2], values[1::2]))


def find_mark(root):
    """The parts of the bird in a parsed SVG file: a dictionary from the name of a part to its element,
    and the names in the order the file paints them. Raises ValueError when a part is missing or double."""
    names = [name for name, _ in PARTS]
    parts, order = {}, []
    for element in root.iter():
        name = element.get('class')
        if name in names:
            if name in parts:
                raise ValueError(f'the part "{name}" is there more than once')
            parts[name] = element
            order.append(name)
    missing = [name for name in names if name not in parts]
    if missing:
        raise ValueError('missing: ' + ', '.join(missing))
    return parts, order


def tile_frame(parts):
    """Where the tile is in its drawing: x and y of its upper left corner, the length of its side, and
    the radius of its corners. Raises ValueError when the outline is not a square with four equal
    corners, each plain or a quarter circle."""
    d = parts['tile'].get('d') or ''
    square = TILE_SQUARE.match(d)
    if square:
        x0, y0, x1, y1, back = (float(v) for v in square.groups())
        if back != x0:
            raise ValueError('the outline of the tile does not close into a square')
        radius = 0.0
    else:
        rounded = TILE_ROUND.match(d)
        if not rounded:
            raise ValueError('the tile is not a path that draws a square, with plain corners or quarter circles')
        # In the order of the path: start, end of the upper edge, radii and end of the first corner, end
        # of the right edge, radii and end of the second corner, and so on around the square.
        (sx, sy, top_end, r1, r2, ax, ay, right_end, r3, r4, bx, by, bottom_end, r5, r6, cx, cy, left_end,
         r7, r8, dx, dy) = (float(v) for v in rounded.groups())
        if len({r1, r2, r3, r4, r5, r6, r7, r8}) != 1:
            raise ValueError('the corners of the tile are not four equal quarter circles')
        radius, x0, y0, x1, y1 = r1, cx, sy, ax, by
        # Every straight edge has to end exactly one radius before the corner of the square.
        expected = ((sx, x0 + radius), (top_end, x1 - radius), (ay, y0 + radius), (right_end, y1 - radius),
                    (bx, x1 - radius), (bottom_end, x0 + radius), (cy, y1 - radius), (left_end, y0 + radius),
                    (dx, sx), (dy, sy))
        if any(abs(got - want) > 0.002 for got, want in expected):
            raise ValueError('the outline of the tile does not close into a square with round corners')
    if abs((x1 - x0) - (y1 - y0)) > 0.002 or x1 <= x0:
        raise ValueError('the tile is not square')
    return x0, y0, x1 - x0, radius


def check_mark(name, root, expect, report):
    """The bird on its tile, read from the numbers of one SVG file. Adds a line of kind svg.mark (the
    parts, their colours, their order, the tile, the way the bird faces) and one of kind svg.eye (the
    measures of eye, pupil and band)."""
    try:
        parts, order = find_mark(root)
        left, top, side, radius = tile_frame(parts)
        unit = side / UNITS

        def in_units(x, y):
            """A point of the drawing in units of the tile, measured from its upper left corner."""
            return (float(x) - left) / unit, (float(y) - top) / unit

        head = in_units(parts['head'].get('cx'), parts['head'].get('cy'))
        head_r = float(parts['head'].get('r')) / unit
        faults = []
        corner = radius / side
        if abs(corner - expect['corner']) > 0.002:
            faults.append(f'the corners of the tile have a radius of {corner:.3f} of its side, expected {expect["corner"]}')
        wanted = [part for part, _ in PARTS]
        if order != wanted:
            faults.append('painted in the order ' + ', '.join(order) + '; expected ' + ', '.join(wanted))
        for part, colour in PARTS:
            if parts[part].get('fill') != colour:
                faults.append(f'the {part} is {parts[part].get("fill")}, expected {colour}')
            if parts[part].get('stroke') not in (None, colour):
                faults.append(f'the {part} has an outline in {parts[part].get("stroke")}, expected {colour}')
        # The way the bird faces: the corner of the bill that is farthest from the middle of the head is
        # its tip, and the tip has to lie to the right of the head.
        bill = BILL_PATH.match(parts['bill'].get('d', ''))
        if not bill:
            faults.append('the bill is not a triangle')
        else:
            tip = max((in_units(x, y) for x, y in points(bill)), key=lambda corner_point: distance(corner_point, head))
            if tip[0] <= head[0] + head_r:
                faults.append('the bill does not point to the right')
        report.add(not faults, 'svg.mark', f'{name}: eight parts in their colours and order, the bill to the right'
                   if not faults else f'{name}: {"; ".join(faults)}')

        # The measures. Everything is compared in units, so the same numbers hold for a tile of any size.
        eye = in_units(parts['eye'].get('cx'), parts['eye'].get('cy'))
        eye_r = float(parts['eye'].get('r')) / unit
        pupil = in_units(parts['pupil'].get('cx'), parts['pupil'].get('cy'))
        pupil_r = float(parts['pupil'].get('r')) / unit
        faults = []
        for what, got, want in (('the head', head, HEAD_AT), ('the eye', eye, EYE_AT)):
            if distance(got, want) > 0.01:
                faults.append(f'{what} is at ({got[0]:.2f}, {got[1]:.2f}), expected {want}')
        for what, got, want in (('the head', head_r, HEAD_R), ('the eye', eye_r, EYE_R), ('the pupil', pupil_r, PUPIL_R)):
            if abs(got - want) > 0.01:
                faults.append(f'{what} has a radius of {got:.2f}, expected {want}')
        if distance(pupil, eye) > 0.001:
            faults.append('the pupil is not at the centre of the eye')
        if pupil_r >= eye_r:
            faults.append('the pupil is not smaller than the eye')
        if distance(eye, head) + eye_r > head_r:
            faults.append('the eye is not inside the head')
        band = BAND_PATH.match(parts['band'].get('d', ''))
        if not band:
            faults.append('the band is not two curves from the eye to a tip and back')
        else:
            start, upper, tip, lower, end = (in_units(x, y) for x, y in points(band))
            # Each end of the band lies on the circle of the eye, and the curve that ends there runs
            # toward (or from) its control point. For a tangent, the line from the end to the control
            # point has to stand at a right angle on the radius of the eye at that end: the cosine of the
            # angle between the two is then 0. 0.01 allows about half a degree.
            for what, on_eye, control in (('begins', start, upper), ('ends', end, lower)):
                if abs(distance(on_eye, eye) - eye_r) > 0.01:
                    faults.append(f'the band {what} {distance(on_eye, eye):.2f} from the centre of the eye, not on its circle')
                    continue
                radius = (on_eye[0] - eye[0], on_eye[1] - eye[1])
                along = (control[0] - on_eye[0], control[1] - on_eye[1])
                cosine = (radius[0] * along[0] + radius[1] * along[1]) / (math.hypot(*radius) * math.hypot(*along))
                if abs(cosine) > 0.01:
                    faults.append(f'where the band {what} it meets the eye at an angle, not on a tangent')
            if distance(tip, head) >= head_r:
                faults.append('the tip of the band is outside the head')
            if tip[0] >= eye[0] - eye_r:
                faults.append('the band does not run back from the eye')
        report.add(not faults, 'svg.eye', f'{name}: eye {EYE_R} in a head of {HEAD_R}, pupil {PUPIL_R} at its centre, '
                   f'the band on a tangent at both ends' if not faults else f'{name}: {"; ".join(faults)}')
    except (ValueError, TypeError, ZeroDivisionError) as error:
        report.add(False, 'svg.mark', f'{name}: {error}')


def check_mono(name, root, report):
    """The bird in one colour. It has no tile, so the frame of the picture is the measure: the picture is
    16 units wide. The eye and its band have to be one hole in the head, and the pupil a dot in the
    middle of the round part of that hole."""
    try:
        found = {element.get('class'): element for element in root.iter() if element.get('class')}
        missing = [part for part in ('mono-body', 'mono-bill', 'mono-head', 'mono-pupil') if part not in found]
        if missing:
            raise ValueError('missing: ' + ', '.join(missing))
        if 'tile' in found:
            raise ValueError('the one-colour mark has a tile')
        unit = float(root.get('width')) / UNITS
        head = found['mono-head']
        match = MONO_HEAD_PATH.match(head.get('d', ''))
        if head.get('fill-rule') != 'evenodd' or not match:
            raise ValueError('the head is not a circle with one hole (two outlines, fill-rule evenodd)')
        pairs = [(x / unit, y / unit) for x, y in points(match)]
        # Caught by the pattern, in order: west, radii, east, radii, west again; then the hole: start,
        # control, tip, control, end, radii of the arc, and the point the arc returns to.
        west, radii, east, _, west_again, start, _, tip, _, end, arc, back = pairs
        pupil = (float(found['mono-pupil'].get('cx')) / unit, float(found['mono-pupil'].get('cy')) / unit)
        faults = []
        middle = ((west[0] + east[0]) / 2, (west[1] + east[1]) / 2)
        if distance(middle, HEAD_AT) > 0.01 or abs(radii[0] - HEAD_R) > 0.01 or abs(distance(west, east) / 2 - HEAD_R) > 0.01 \
                or west != west_again:
            faults.append('the head is not the circle of the design')
        if distance(pupil, EYE_AT) > 0.01 or abs(float(found['mono-pupil'].get('r')) / unit - PUPIL_R) > 0.01:
            faults.append('the pupil is not where or as large as designed')
        if abs(arc[0] - EYE_R) > 0.01 or arc[0] != arc[1]:
            faults.append('the round part of the hole does not have the radius of the eye')
        if back != start or abs(distance(start, pupil) - EYE_R) > 0.01 or abs(distance(end, pupil) - EYE_R) > 0.01:
            faults.append('the round part of the hole is not a circle around the pupil')
        if distance(tip, middle) >= HEAD_R:
            faults.append('the hole reaches outside the head')
        # The body is two closed outlines in one path: the back, and the line that closes the open front.
        # Without the line the front of the bird has no edge at all.
        body = found['mono-body'].get('d', '')
        if (body.count('M'), body.count('Z')) != (2, 2):
            faults.append('the body is not two closed outlines, the back and the line along the front')
        report.add(not faults, 'svg.mono', f'{name}: eye and band are one hole in the head, the pupil in its round '
                   f'part, the front closed by a line'
                   if not faults else f'{name}: {"; ".join(faults)}')
    except (ValueError, TypeError, ZeroDivisionError) as error:
        report.add(False, 'svg.mono', f'{name}: {error}')


def strip_squares(root):
    """The squares of the row along the foot, as dictionaries of numbers plus the fill of each."""
    groups = [g for g in root.iter(NS + 'g') if g.get('class') == 'bit-strip']
    if len(groups) != 1:
        raise ValueError(f'{len(groups)} rows of squares, expected 1')
    squares = []
    for rect in groups[0].iter(NS + 'rect'):
        square = {key: float(rect.get(key, 0)) for key in ('x', 'y', 'width', 'height')}
        square['fill'] = rect.get('fill')
        squares.append(square)
    return squares


def bit_of_fill(square):
    """A bright square is a one and a dim square a zero; any other colour is no bit."""
    if square['fill'] not in (SEA, MUTED):
        raise ValueError(f'a square is {square["fill"]}, which is neither a one ({SEA}) nor a zero ({MUTED})')
    return 1 if square['fill'] == SEA else 0


def parse_svg(name, text, report):
    """The parsed file, or None after a line of kind svg.parse when it is not well-formed XML."""
    try:
        return ET.fromstring(text)
    except ET.ParseError as error:
        report.add(False, 'svg.parse', f'{name}: not well-formed XML ({error})')
        return None


def check_self_contained(name, text, root, report):
    """Self-contained: nothing but plain shapes, and nothing that points outside the file. The raw text is
    searched as well because a declaration such as an entity never becomes an element of the tree."""
    problems = []
    for element in root.iter():
        tag = element.tag.replace(NS, '') if isinstance(element.tag, str) else str(element.tag)
        if tag not in ALLOWED_TAGS:
            problems.append(f'element {tag}')
        for attribute, value in element.attrib.items():
            if attribute not in ALLOWED_ATTRIBUTES:
                problems.append(f'attribute {attribute} on {tag}')
            if 'url(' in value or '://' in value or value.startswith('data:'):
                problems.append(f'a reference in {attribute} on {tag}')
    for forbidden in ('<!DOCTYPE', '<!ENTITY', '<?xml-stylesheet'):
        if forbidden in text:
            problems.append(forbidden)
    report.add(not problems, 'svg.self-contained',
               f'{name}: shapes only, no text, picture, script, style or link' if not problems
               else f'{name}: {", ".join(sorted(set(problems)))}')


def check_svg(name, text, expect, report):
    """All checks on one logo file in SVG form, given as text so that the self-test can pass in an
    altered copy."""
    root = parse_svg(name, text, report)
    if root is None:
        return
    check_self_contained(name, text, root, report)

    # Palette: every fill and every outline is one of the colours this file may use.
    used = {element.get(key) for element in root.iter() for key in ('fill', 'stroke') if element.get(key) is not None}
    stray = used - expect['colours']
    report.add(not stray, 'svg.fills', f'{name}: colours {", ".join(sorted(used))}' if not stray
               else f'{name}: colours outside its palette: {", ".join(sorted(stray))}')

    # Yellow belongs to the eye and its band. A yellow bill or a yellow letter would be a different logo.
    misused = sorted({element.get('class') or element.tag.replace(NS, '') for element in root.iter()
                      if EYE in (element.get('fill'), element.get('stroke')) and element.get('class') not in ('eye', 'band')})
    report.add(not misused, 'svg.yellow', f'{name}: yellow is used by the eye and its band only' if not misused
               else f'{name}: yellow is also used by: {", ".join(misused)}')

    # The viewBox is the stated size, so one unit of the drawing is one pixel at its natural size.
    box = [float(v) for v in root.get('viewBox', '0 0 0 0').split()]
    same = box[:2] == [0.0, 0.0] and box[2] == float(root.get('width', -1)) and box[3] == float(root.get('height', -1))
    report.add(same, 'svg.viewbox', f'{name}: viewBox equals width and height ({root.get("width")} x {root.get("height")})')

    if expect['kind'] == 'tile':
        check_mark(name, root, expect, report)
    else:
        check_mono(name, root, report)

    # The foot of the social preview, read from the fills of its squares.
    if expect.get('foot'):
        try:
            squares = strip_squares(root)
            spelled = read_squares(squares, bit_of_fill)
            inside = min(s['x'] for s in squares) >= 0 and max(s['x'] + s['width'] for s in squares) <= box[2]
            report.add(spelled == NAME and inside, 'svg.foot', f'{name}: the squares read {spelled}'
                       + ('' if spelled == NAME else f', expected {NAME}') + ('' if inside else ', and run off the picture'))
        except ValueError as error:
            report.add(False, 'svg.foot', f'{name}: {error}')

    # The name is there as outlines, in the colours this file is meant to show it in. Letters in the
    # wrong colour would be the light logo on a dark page: there, but unreadable.
    if 'letters' in expect:
        fills = {el.get('fill') for el in root.iter(NS + 'path') if el.get('class') == 'letters' and el.get('d')}
        report.add(fills == expect['letters'], 'svg.letters', f'{name}: the letters are outlines in {", ".join(sorted(fills)) or "no colour"}'
                   + ('' if fills == expect['letters'] else f', expected {", ".join(sorted(expect["letters"]))}'))


# ---------------------------------------------------------------------------------------------------------
# 5. The bitmaps. The drawing a bitmap was rendered from says where the tile is; the pixels then have to
#    show the bird at that place.
# ---------------------------------------------------------------------------------------------------------


def flatten(image, back):
    """The picture as it looks on a page of one colour: every transparent pixel shows that colour. Returns
    width, height and the pixels as a run of bytes, three per pixel, row after row."""
    flat = Image.new('RGBA', image.size, rgb(back) + (255,))
    flat.alpha_composite(image.convert('RGBA'))
    return flat.width, flat.height, flat.convert('RGB').tobytes()


def pixel_at(pixels, width, x, y):
    """The colour of one pixel in a run of bytes as flatten() returns it. A position with a fraction counts
    for the pixel it falls in."""
    start = (int(y) * width + int(x)) * 3
    return tuple(pixels[start:start + 3])


def check_bitmap(name, image, expect, source_text, report, byte_count=None):
    """All checks on one bitmap: its size, the bird at the place its drawing has it, the yellow, and the
    row of squares where there is one."""
    if 'size' in expect:
        report.add(image.size == expect['size'], 'png.size',
                   f'{name}: {image.width} x {image.height} pixels' + ('' if image.size == expect['size']
                                                                      else f', expected {expect["size"][0]} x {expect["size"][1]}'))
    if 'max_bytes' in expect and byte_count is not None:
        report.add(byte_count < expect['max_bytes'], 'png.bytes', f'{name}: {byte_count} bytes, limit {expect["max_bytes"]}')
    root = ET.fromstring(source_text)
    # How many pixels one unit of the drawing became, taken from the widths. The height has to follow
    # the same number, or the picture is squeezed; and where a scale is prescribed it has to be that one.
    scale = image.width / float(root.get('width'))
    fits = abs(image.height - float(root.get('height')) * scale) <= 0.5 and scale == expect.get('scale', scale)
    report.add(fits, 'png.matches-svg', f'{name}: {expect["source"]} at {scale:g} pixels to the unit'
               + ('' if fits else ', but the height does not follow or the scale is not the one asked for'))
    try:
        parts, _ = find_mark(root)
    except ValueError as error:
        report.add(False, 'png.bird', f'{name}: its drawing has no bird ({error})')
        return
    left, top, side, radius = (value * scale for value in tile_frame(parts))
    unit = side / UNITS
    width, height, pixels = flatten(image, expect['back'])
    colours = [INK, PAPER, SEA, EYE, MUTED, SOFT, WHITE, NIGHT]

    # The bird, place by place. The corner of the tile is one more place: a round corner shows the page,
    # a square one the tile.
    round_corner = radius > 0
    places = [probe for probe in PROBES if side >= probe[3]]
    places.append(('the corner of the tile', (0.05, 0.05), expect['back'] if round_corner else SEA, 16))
    wrong = []
    for what, (x, y), colour, _ in places:
        px, py = left + x * unit, top + y * unit
        if not (0 <= px < width and 0 <= py < height):
            wrong.append(f'{what} lies outside the picture')
            continue
        seen = nearest_colour(pixel_at(pixels, width, px, py), colours)
        if seen != colour:
            wrong.append(f'{what} shows {seen}, expected {colour}')
    report.add(not wrong, 'png.bird', f'{name}: the bird is where its drawing has it ({len(places)} places)'
               if not wrong else f'{name}: {"; ".join(wrong)}')

    # The yellow: every pixel that is nearer to the yellow than to any other colour. All of them have to
    # lie in the box around eye and band (one pixel of slack for blended edges), and their number has to
    # be about what the yellow area predicts. Each colour is judged once and remembered, since a picture
    # has far fewer colours than pixels.
    box = (left + YELLOW_BOX[0] * unit - 1, top + YELLOW_BOX[1] * unit - 1,
           left + YELLOW_BOX[2] * unit + 1, top + YELLOW_BOX[3] * unit + 1)
    verdicts, count, outside = {}, 0, 0
    for index in range(0, len(pixels), 3):
        key = pixels[index:index + 3]
        yellow = verdicts.get(key)
        if yellow is None:
            yellow = verdicts[key] = nearest_colour(key, colours) == EYE
        if yellow:
            count += 1
            x, y = (index // 3) % width, (index // 3) // width
            # A pixel reaches from x to x + 1, so it is outside when it ends before the box or starts after it.
            if x + 1 <= box[0] or x >= box[2] or y + 1 <= box[1] or y >= box[3]:
                outside += 1
    predicted = YELLOW_AREA * unit * unit
    enough = YELLOW_LEAST * predicted <= count <= YELLOW_MOST * predicted
    report.add(enough and not outside, 'png.yellow',
               f'{name}: {count} yellow pixels, all at the eye (the area predicts {predicted:.0f})' if enough and not outside
               else f'{name}: {count} yellow pixels where the area predicts {predicted:.0f}, {outside} of them away from the eye')

    # The foot: each square of the drawing is looked up in the bitmap at its middle.
    if expect.get('foot'):
        try:
            def bit_of_pixel(square):
                """One bit, read from the bitmap at the middle of a square of the drawing."""
                seen = nearest_colour(pixel_at(pixels, width, (square['x'] + square['width'] / 2) * scale,
                                               (square['y'] + square['height'] / 2) * scale), [SEA, MUTED, expect['back']])
                if seen == expect['back']:
                    raise ValueError(f'no square where the drawing has one, at x {square["x"]:g}')
                return 1 if seen == SEA else 0
            spelled = read_squares(strip_squares(root), bit_of_pixel)
            report.add(spelled == NAME, 'png.foot', f'{name}: the pixels of the squares read {spelled}'
                       + ('' if spelled == NAME else f', expected {NAME}'))
        except ValueError as error:
            report.add(False, 'png.foot', f'{name}: {error}')


# ---------------------------------------------------------------------------------------------------------
# 6. Contrast, as WCAG 2.2 defines it: the relative luminance of each colour, then (lighter + 0.05) /
#    (darker + 0.05).
# ---------------------------------------------------------------------------------------------------------


def luminance(colour):
    """Relative luminance of a colour, from 0 (black) to 1 (white): each channel is first turned from its
    stored value into linear light, then the three are weighted by how bright the eye finds them."""
    def channel(value):
        """One channel, 0 to 255, as linear light: the sRGB curve undone."""
        value /= 255
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(v) for v in rgb(colour))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(one, other):
    """Contrast of two colours, from 1 (the same colour) to 21 (black on white)."""
    lighter, darker = sorted((luminance(one), luminance(other)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def check_contrast(pairs, report):
    """One line per pair of colours: the contrast it has and the least that is wanted of it."""
    for one, other, least, where in pairs:
        ratio = contrast(one, other)
        report.add(ratio >= least, 'contrast', f'{one} on {other}: {ratio:.2f} to 1, at least {least} wanted ({where})')


# ---------------------------------------------------------------------------------------------------------
# 7. Running the checks over a folder.
# ---------------------------------------------------------------------------------------------------------


def read_text(folder, name):
    """One file of the folder as text."""
    with open(os.path.join(folder, name), encoding='utf-8') as handle:
        return handle.read()


def check_folder(folder):
    """Every check on the files of one folder, in a fixed order: the logo files in SVG form, the other
    SVG files, the bitmaps, the pictures inside favicon.ico, then the contrast of the palette. Returns
    the Report."""
    report = Report()
    for name, expect in SVG_FILES.items():
        check_svg(name, read_text(folder, name), expect, report)
    for name in OTHER_SVG:
        text = read_text(folder, name)
        root = parse_svg(name, text, report)
        if root is not None:
            check_self_contained(name, text, root, report)
    for name, expect in PNG_FILES.items():
        path = os.path.join(folder, name)
        with Image.open(path) as image:
            image.load()
            check_bitmap(name, image, expect, read_text(folder, expect['source']), report, os.path.getsize(path))
    # favicon.ico: the pictures it holds, each checked like the PNG of the same size.
    ico_name, sides = FAVICON
    with Image.open(os.path.join(folder, ico_name)) as ico:
        held = sorted(size[0] for size in ico.ico.sizes())
        report.add(held == sorted(sides), 'ico.sizes', f'{ico_name}: holds pictures of {held} pixels')
        for side in held:
            frame = ico.ico.getimage((side, side))
            expect = dict(PNG_FILES.get(f'png/icon-{side}.png', {}))
            if expect:
                check_bitmap(f'{ico_name} [{side}]', frame, expect, read_text(folder, expect['source']), report)
    check_contrast(CONTRAST, report)
    return report


# ---------------------------------------------------------------------------------------------------------
# 8. The self-test. Each control alters a copy of a real file in memory in one known way and states which
#    kind of check has to fail on it. A control that passes every check means that check cannot fail and
#    proves nothing; the self-test then exits with 1.
# ---------------------------------------------------------------------------------------------------------


def element_of(text, name):
    """The one element with a class, as a regular-expression match on the text of an SVG file."""
    found = re.search(rf'<\w+ class="{name}"[^>]*/>', text)
    if not found:
        raise ValueError(f'no element of class {name}')
    return found


def with_attribute(text, name, attribute, value):
    """The text of an SVG file with one attribute of one element set to another value. The pattern takes
    an attribute name only where it stands on its own, so "r" does not match inside "rx" or "stroke",
    and "fill" does not match "fill-rule"."""
    found = element_of(text, name)
    changed, count = re.subn(rf'(?<![\w-]){attribute}="[^"]*"', f'{attribute}="{value}"', found.group(0), count=1)
    if count != 1:
        raise ValueError(f'the {name} has no attribute {attribute}')
    return text[:found.start()] + changed + text[found.end():]


def attribute_of(text, name, attribute):
    """The value of one attribute of the one element with a class."""
    return re.search(rf'(?<![\w-]){attribute}="([^"]*)"', element_of(text, name).group(0)).group(1)


def without(text, name):
    """The text of an SVG file with one element taken out."""
    found = element_of(text, name)
    return text[:found.start()] + text[found.end():]


def self_test(folder):
    """Runs every control and prints for each whether the check it was aimed at caught it, with the line
    that check gave as its reason. Returns 0 when every control behaved as expected, else 1."""
    mark_text = read_text(folder, 'mark.svg')
    social_text = read_text(folder, 'social-preview.svg')
    dark_text = read_text(folder, 'logo-dark.svg')
    mono_text = read_text(folder, 'mark-mono.svg')

    def svg_control(text, name='mark.svg'):
        """The SVG checks on an altered text, under the name of the file it was made from."""
        report = Report()
        check_svg(name, text, SVG_FILES[name], report)
        return report

    def bitmap_control(name, alter):
        """The bitmap checks on a copy of a bitmap that alter() has changed in memory."""
        expect = PNG_FILES[name]
        with Image.open(os.path.join(folder, name)) as image:
            altered = alter(image.convert('RGBA'))
        report = Report()
        check_bitmap(name, altered, expect, read_text(folder, expect['source']), report)
        return report

    def tile_pixels(name):
        """Where the tile is in a bitmap: left, top and the pixels to a unit, from the bitmap's drawing."""
        expect = PNG_FILES[name]
        root = ET.fromstring(read_text(folder, expect['source']))
        with Image.open(os.path.join(folder, name)) as image:
            scale = image.width / float(root.get('width'))
        left, top, side, _ = (value * scale for value in tile_frame(find_mark(root)[0]))
        return left, top, side / UNITS

    def paint(name, box_units, colour):
        """Paints one colour over a box given in units of the tile of a bitmap."""
        left, top, unit = tile_pixels(name)

        def alter(image):
            """Paints the box on the copy it is handed and returns that copy."""
            ImageDraw.Draw(image).rectangle([left + box_units[0] * unit, top + box_units[1] * unit,
                                             left + box_units[2] * unit - 1, top + box_units[3] * unit - 1], fill=rgb(colour) + (255,))
            return image
        return alter

    def paint_pixels(box, colour):
        """Paints one colour over a box given in pixels: left, top, right, bottom, the last two included."""
        def alter(image):
            """Paints the box on the copy it is handed and returns that copy."""
            ImageDraw.Draw(image).rectangle(list(box), fill=rgb(colour) + (255,))
            return image
        return alter

    # Numbers taken from the real mark.svg, for the controls that move or resize a part of it.
    side = tile_frame(find_mark(ET.fromstring(mark_text))[0])[2]
    unit = side / UNITS
    eye_r = attribute_of(mark_text, 'eye', 'r')
    # The band with the control point of its upper edge moved 1.5 units down: the edge then leaves the eye
    # at an angle. The control point is the second pair of numbers of the path.
    band = attribute_of(mark_text, 'band', 'd')
    numbers = re.findall(r'-?\d+(?:\.\d+)?', band)
    bent = band.replace(f'Q{numbers[2]},{numbers[3]} ', f'Q{numbers[2]},{float(numbers[3]) + 1.5 * unit:g} ', 1)
    # The bill mirrored at the middle of the tile, so that it points to the left.
    bill = attribute_of(mark_text, 'bill', 'd')
    bill_numbers = [float(v) for v in re.findall(r'-?\d+(?:\.\d+)?', bill)]
    mirrored_bill = 'M{:g},{:g} L{:g},{:g} L{:g},{:g} Z'.format(*[side - v if i % 2 == 0 else v for i, v in enumerate(bill_numbers)])
    # The head moved in front of the bill in the file, which paints it before the bill.
    head_first = without(mark_text, 'head').replace(element_of(mark_text, 'bill').group(0),
                                                    element_of(mark_text, 'head').group(0) + '\n' + element_of(mark_text, 'bill').group(0))
    # The foot of the social preview: its squares as they stand in the file.
    strip = re.search(r'<g class="bit-strip">(.*?)</g>', social_text, re.S)
    squares = re.findall(r'<rect [^>]*/>', strip.group(1))
    last = squares[-1]
    flipped = last.replace(SEA, '@').replace(MUTED, SEA).replace('@', MUTED)
    one_flipped = social_text.replace(last, flipped)
    one_missing = social_text.replace(squares[10], '', 1)

    def second_outline_cut(part):
        """The path of a part of the one-colour mark with its second outline taken off. Every outline
        ends in Z, so the text up to the first Z is the first outline."""
        d = attribute_of(mono_text, part, 'd')
        return d[:d.index('Z') + 1]

    # The same last square in the bitmap, in pixels (the social preview is drawn at one pixel to the unit).
    sx, sy, sw = (float(re.search(rf' {key}="([^"]*)"', last).group(1)) for key in ('x', 'y', 'width'))
    pale = '#FFE89A'

    controls = [
        ('the eye and its band are red', 'svg.fills', lambda: svg_control(mark_text.replace(EYE, '#FF0000'))),
        ('the eye sits in front of the head', 'svg.eye',
         lambda: svg_control(with_attribute(with_attribute(mark_text, 'eye', 'cx', f'{13 * unit:g}'), 'pupil', 'cx', f'{13 * unit:g}'))),
        ('the pupil is off the centre of the eye', 'svg.eye',
         lambda: svg_control(with_attribute(mark_text, 'pupil', 'cx', f'{9 * unit:g}'))),
        ('the pupil is as large as the eye', 'svg.eye', lambda: svg_control(with_attribute(mark_text, 'pupil', 'r', eye_r))),
        ('the upper edge of the band leaves the eye at an angle', 'svg.eye',
         lambda: svg_control(with_attribute(mark_text, 'band', 'd', bent))),
        ('the pupil is missing', 'svg.mark', lambda: svg_control(without(mark_text, 'pupil'))),
        ('the head is painted before the bill', 'svg.mark', lambda: svg_control(head_first)),
        ('the bird looks to the left', 'svg.mark', lambda: svg_control(with_attribute(mark_text, 'bill', 'd', mirrored_bill))),
        ('the tile has plain corners', 'svg.mark',
         lambda: svg_control(with_attribute(mark_text, 'tile', 'd', f'M0,0 H{side:g} V{side:g} H0 Z'))),
        ('the tile is a rect with an rx attribute, which CairoSVG draws with flatter corners', 'svg.mark',
         lambda: svg_control(mark_text.replace(element_of(mark_text, 'tile').group(0),
                                               f'<rect class="tile" x="0" y="0" width="{side:g}" height="{side:g}" '
                                               f'rx="{CORNER * side:g}" fill="{SEA}"/>'))),
        ('the bill is yellow', 'svg.yellow',
         lambda: svg_control(with_attribute(with_attribute(mark_text, 'bill', 'fill', EYE), 'bill', 'stroke', EYE))),
        ('a text element is added', 'svg.self-contained',
         lambda: svg_control(mark_text.replace('</svg>', '<text x="10" y="20">yelloweye</text></svg>'))),
        ('a picture linked from another site is added', 'svg.self-contained',
         lambda: svg_control(mark_text.replace('</svg>', '<image href="https://example.org/a.png" width="9" height="9"/></svg>'))),
        ('a style attribute is added to the head', 'svg.self-contained',
         lambda: svg_control(mark_text.replace('class="head"', 'class="head" style="opacity:0.5"'))),
        ('the last square of the foot is flipped (the name ends in d)', 'svg.foot',
         lambda: svg_control(one_flipped, 'social-preview.svg')),
        ('one square of the foot is missing', 'svg.foot', lambda: svg_control(one_missing, 'social-preview.svg')),
        ('the letters of the dark logo are navy', 'svg.letters',
         lambda: svg_control(with_attribute(dark_text, 'letters', 'fill', INK), 'logo-dark.svg')),
        ('the one-colour mark has no hole for the eye', 'svg.mono',
         lambda: svg_control(with_attribute(mono_text, 'mono-head', 'd', second_outline_cut('mono-head')), 'mark-mono.svg')),
        ('the one-colour mark has lost the line along its front', 'svg.mono',
         lambda: svg_control(with_attribute(mono_text, 'mono-body', 'd', second_outline_cut('mono-body')), 'mark-mono.svg')),
        ('the eye is painted over in icon-64.png', 'png.yellow',
         lambda: bitmap_control('png/icon-64.png', paint('png/icon-64.png', (3, 3.5, 10.5, 7.5), INK))),
        ('a yellow square in a corner of social-preview.png', 'png.yellow',
         lambda: bitmap_control('social-preview.png', paint_pixels((40, 40, 59, 59), EYE))),
        ('the pupil is yellow in icon-16.png', 'png.bird',
         lambda: bitmap_control('png/icon-16.png', paint_pixels((8, 5, 8, 5), EYE))),
        ('icon-48.png is mirrored, the bird looks to the left', 'png.bird',
         lambda: bitmap_control('png/icon-48.png', lambda image: image.transpose(Image.Transpose.FLIP_LEFT_RIGHT))),
        ('the last square of the foot is painted over in social-preview.png', 'png.foot',
         lambda: bitmap_control('social-preview.png', paint_pixels((sx - 1, sy - 1, sx + sw, sy + sw), INK))),
        ('avatar-512.png is scaled to 500 pixels', 'png.size',
         lambda: bitmap_control('png/avatar-512.png', lambda image: image.resize((500, 500)))),
        ('logo-light.png is squeezed to half its height', 'png.matches-svg',
         lambda: bitmap_control('png/logo-light.png', lambda image: image.resize((image.width, image.height // 2)))),
        (f'a pale yellow {pale} on white', 'contrast',
         lambda: (lambda r: (check_contrast([(pale, WHITE, 3.0, 'control')], r), r)[1])(Report())),
    ]
    wrong = 0
    for description, kind, run in controls:
        report = run()
        # What the expected check said about the altered copy: the proof that it failed for this reason.
        reasons = [text for ok, line_kind, text in report.lines if not ok and line_kind == kind]
        wrong += not reasons
        print(f'{"caught" if reasons else "MISSED"}  {description}')
        print(f'        {kind}: ' + (reasons[0] if reasons else
              f'did not fail (failed instead: {", ".join(sorted(report.failed_kinds())) or "nothing"})'))
    # The other direction: the unaltered files must pass, or "caught" above would mean nothing.
    clean = check_folder(folder).failed_kinds()
    print(f'{"clean " if not clean else "MISSED"}  the unaltered files: ' + ('every check passes' if not clean
          else f'failed {", ".join(sorted(clean))}'))
    wrong += bool(clean)
    print(f'{len(controls) + 1 - wrong} of {len(controls) + 1} controls behaved as expected')
    return 1 if wrong else 0


def main():
    """Reads the command line and runs the checks or the self-test. Returns the exit status."""
    parser = argparse.ArgumentParser(description='Check the logo files.')
    parser.add_argument('--dir', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'),
                        help='folder that holds the logo files (default: the folder above tools/)')
    parser.add_argument('--self-test', action='store_true', help='alter copies of the files in memory and require the checks to fail')
    args = parser.parse_args()
    folder = os.path.abspath(args.dir)
    try:
        if args.self_test:
            return self_test(folder)
        return 1 if check_folder(folder).show() else 0
    except OSError as error:
        print(f'cannot read a file: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
