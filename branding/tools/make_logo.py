#!/usr/bin/env python3
"""Draws every logo file of the project from the description at the top of this file.

    python3 -I branding/tools/make_logo.py              # writes into branding/, the folder above tools/
    python3 -I branding/tools/make_logo.py --out DIR    # writes into DIR instead

The SVG files are the masters. The PNG and ICO files are renders of them, made with rsvg-convert and with
ImageMagick's convert. Without those two programs the SVG files are still written and the script says
which renders it left out.

Why a script and not hand-drawn files: a drawing made of numbers can be checked. Every measure of the
bird is a constant in section 2, so check_logo.py can read the finished files back and prove that the
eye sits where it should, that the band meets it on a tangent, that yellow is used for the eye and for
nothing else, and that the row of squares on the social preview spells the name. It also keeps a change
cheap: another name, another tagline or another colour is an edit to section 1 and one run.

Needs: Python 3 with fontTools, the program hb-shape (Ubuntu package libharfbuzz-bin) and the two font
files named in section 1 (Ubuntu packages fonts-dosis and fonts-ibm-plex). No font is embedded in any
output: the letters are written into the SVG files as outlines, so the files look the same on a machine
that has none of these fonts.
"""
import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys

import fontTools
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

# ---------------------------------------------------------------------------------------------------------
# 1. The description. Everything a rename or a recolour has to touch is in this section.
# ---------------------------------------------------------------------------------------------------------

# The wordmark, exactly as it is set. Lower case on purpose: it is also how the repository name is typed.
NAME = 'yelloweye'

# The line of plain text on the social preview.
TAGLINE = 'Linux eBPF telemetry sensor'

# The text that the row of squares along the foot of the social preview spells, one byte per letter (see
# section 3). It is the name itself. Any ASCII text of about that length fits the width.
FOOT_TEXT = NAME

# The palette. Four colours carry the logo; the last two are used on the social preview only.
INK = '#0B2230'     # deep navy: head and back of the bird, its pupil, the letters on light pages, and the
#                     background of the social preview
PAPER = '#F4EFE6'   # warm off-white: front and bill of the bird, and the letters on dark pages
SEA = '#3D7E9A'     # slate blue: the tile behind the bird. It has to sit between the two colours of the
#                     bird, clear of the navy and clear of the off-white, and it has to show on a white page
#                     and on a near-black one alike, so that one tile serves both. check_logo.py holds
#                     each of those pairs to a contrast of at least 3 to 1.
EYE = '#FFC629'     # yellow: the eye and the band behind it, and nothing else in the whole set. Yellow on a
#                     white page has a contrast of about 1.6 to 1, so it never touches a page: it always
#                     lies on the navy head, where it has more than 10 to 1.
MUTED = '#1E465C'   # a navy one step lighter than INK: the zeros in the row of squares, which stay quiet
SOFT = '#9FB3BF'    # grey-blue: the tagline on the social preview

# The typefaces. Both are licensed under the SIL Open Font License 1.1, whose preamble says that the
# licence does not apply to a document created with a font, so the outlines in the SVG files carry no
# licence of their own.
#   Dosis ExtraBold (Edgar Tolentino, Pablo Impallari, Igino Marini, 2011): a sans whose strokes end in
#   half circles. Round ends suit a mark that is drawn from circles and soft curves.
#   IBM Plex Mono Medium (IBM): one plain technical line under the name, and the captions of the preview.
WORDMARK_FACE = ('Dosis', 'ExtraBold')
TEXT_FACE = ('IBM Plex Mono', 'Medium')
# Where Ubuntu 24.04 puts the two files. main() looks there first and asks fontconfig second; a path given
# on the command line (--wordmark-font, --text-font) overrides both.
WORDMARK_FONT = '/usr/share/fonts/opentype/dosis/Dosis-ExtraBold.otf'
TEXT_FONT = '/usr/share/fonts/truetype/ibm-plex/IBMPlexMono-Medium.ttf'

# How thick a vertical stroke of the wordmark is, in units of the mark (the tile is 16 units to the side).
# 1.5 is the radius of the eye, so a stroke of the letters is half as thick as the eye is wide. That one
# number ties the size of the name to the size of the mark: every size of the wordmark in this file
# follows from it and from the unit of the tile beside or above the letters.
WORDMARK_STEM = 1.5

# ---------------------------------------------------------------------------------------------------------
# 2. Geometry of the mark, in units.
#
#    The mark is a penguin seen from the side, head and shoulders, on a square tile with rounded corners.
#    The bird looks to the right. As in SVG, x grows to the right and y grows downward, and (0, 0) is the
#    upper left corner of the tile.
#
#    The bird is a yellow-eyed penguin (hoiho, Megadyptes antipodes), and it is drawn from what sets that
#    species apart: a yellow eye, and a band of yellow feathers that runs from the eye toward the back of
#    the head. Everything else is kept to the plain colouring of a penguin, dark above and pale in front,
#    so that the eye is the one coloured thing in the picture.
# ---------------------------------------------------------------------------------------------------------

GRID = 16          # the tile is 16 units to the side. 16, because the icons are 16, 32, 48, 64, 128 and 256
#                    pixels: a unit is then a whole number of pixels at every one of those sizes, and a point
#                    on a half unit is the middle of a pixel in the smallest icon.
CORNER = 0.22      # corner radius of the tile as a part of its side: 3.52 units

HEAD = (7.2, 6.0)  # centre of the head, which is a circle
HEAD_R = 3.9       # its radius

# The eye. Its centre lies on half units, the middle of a pixel in the 16 pixel icon. There the pupil
# covers about 97 percent of that one pixel and the yellow covers about 91 percent of each of the four
# pixels beside it, so the smallest icon shows a dark dot in a yellow ring and not a blur across pixels.
EYE_AT = (8.5, 5.5)
EYE_R = 1.5        # the yellow disc: 3 pixels across in the 16 pixel icon
PUPIL_R = 0.62     # the dark dot in it

# The band of yellow feathers behind the eye. It is one shape with two curved edges. The upper edge leaves
# the eye near its highest point, the lower edge comes back to the eye at its lower left, and both meet
# the circle of the eye on a tangent: eye and band then read as one piece, with no notch where they join.
# Angles are in degrees, counted anticlockwise as seen on the screen, from three o'clock.
BAND_LEAVES = 100       # where the upper edge leaves the eye: just behind the highest point
BAND_REACH = 2.6        # how far the upper edge is pulled along that tangent before it bends down to the tip
BAND_TIP = (3.75, 6.1)  # the pointed end: 0.45 units inside the back of the head, a little below the eye
BAND_RETURNS = 230      # where the lower edge meets the eye again
BAND_PULL = 1.9         # how far before that point the lower edge is already running along the tangent

# The bill: a slim wedge that points a little downward. Its base lies inside the head and is covered by
# it, so only the part in front of the face shows. The wedge is outlined in its own colour with round
# joins, BILL_ROUND units wide, which rounds the tip.
BILL = ((10.7, 5.7), (14.1, 7.0), (10.2, 7.6))   # upper end of the base, tip, lower end of the base
BILL_ROUND = 0.4

# The body, cut off by the lower edge of the tile the way a portrait is. The back runs from the back of the
# head down to that edge; the front swells forward under the bill. Both end on the straight part of the
# lower edge, which reaches from 3.52 to 12.48 between the round corners, so nothing has to be clipped.
BACK = ((3.35, 6.6), (2.5, 11.5), (3.6, 16))   # start on the head, control point, end on the lower edge
THROAT = 42                                    # where the pale front begins on the head: degrees below three o'clock
FRONT = ((13.4, 12.2), (12.4, 16))             # outline of the front, from the throat: control point, end
INNER = ((7.0, 11.6), (8.2, 16))               # the edge between front and back, from the throat: control point, end

# In the one-colour version the pale front cannot be painted. It is left open, and a line of this width
# follows its outline to close the shape.
MONO_LINE = 0.55

def n(value):
    """A coordinate as text: at most three decimals, no trailing zeros, so the files stay small and stable."""
    text = f'{value:.3f}'.rstrip('0').rstrip('.')
    return '0' if text in ('', '-0') else text


def on_circle(centre, radius, degrees):
    """The point of a circle at an angle. Angles are counted anticlockwise as seen on the screen, from
    three o'clock; since y grows downward in SVG, the sine is subtracted."""
    angle = math.radians(degrees)
    return centre[0] + radius * math.cos(angle), centre[1] - radius * math.sin(angle)


def travel(degrees):
    """The direction in which a point moves when it goes anticlockwise around a circle, at the place
    given by the angle, as a vector of length 1. It is the derivative of on_circle by the angle."""
    angle = math.radians(degrees)
    return -math.sin(angle), -math.cos(angle)


def band_points():
    """The five points of the band, in the order they are drawn: where the upper edge leaves the eye, the
    control point of the upper edge, the tip, the control point of the lower edge, and where the lower
    edge meets the eye again.

    Each edge is a quadratic curve, which starts toward its control point and arrives from it. A control
    point that lies on the tangent of the circle therefore makes the edge touch the circle on that
    tangent. The upper edge starts at the circle, so its control point lies ahead of the start, in the
    direction of travel. The lower edge ends at the circle, so its control point lies behind the end."""
    start = on_circle(EYE_AT, EYE_R, BAND_LEAVES)
    ahead = travel(BAND_LEAVES)
    upper = (start[0] + BAND_REACH * ahead[0], start[1] + BAND_REACH * ahead[1])
    end = on_circle(EYE_AT, EYE_R, BAND_RETURNS)
    onward = travel(BAND_RETURNS)
    lower = (end[0] - BAND_PULL * onward[0], end[1] - BAND_PULL * onward[1])
    return start, upper, BAND_TIP, lower, end


def throat_point():
    """Where the pale front begins: on the outline of the head, THROAT degrees below three o'clock. The
    point is taken a hundredth of a unit inside the circle, so that the sharp upper corner of the front
    is covered by the head and cannot show as a spike beside it."""
    return on_circle(HEAD, HEAD_R - 0.01, -THROAT)


def tile_path(left, top, side, radius):
    """The outline of the tile as path data: a square whose corners are quarter circles. radius is the
    corner radius as a part of the side.

    A rect element with an rx attribute would say the same in fewer characters, and librsvg draws the two
    alike, pixel for pixel. CairoSVG does not. Version 2.7.1 draws the corner of a rounded rect as a curve
    whose second control point is misplaced (shapes.py, function rect), and that curve lies up to 2.7
    percent of the radius inside the quarter circle: about three pixels on the tile of the lockup at three
    times its size. An arc in a path is drawn alike by both. So the tile is a path, and the picture does
    not depend on which of the two programs renders it. Each "A r,r 0 0 1 x,y" is a quarter circle,
    clockwise as seen on the screen. With a radius of 0 the arcs are left out, because an arc of radius 0
    is a special case of its own in SVG."""
    r = side * radius
    x0, y0, x1, y1 = left, top, left + side, top + side
    if r == 0:
        return f'M{n(x0)},{n(y0)} H{n(x1)} V{n(y1)} H{n(x0)} Z'
    arc = f'A{n(r)},{n(r)} 0 0 1'
    return (f'M{n(x0 + r)},{n(y0)} H{n(x1 - r)} {arc} {n(x1)},{n(y0 + r)} V{n(y1 - r)} {arc} {n(x1 - r)},{n(y1)} '
            f'H{n(x0 + r)} {arc} {n(x0)},{n(y1 - r)} V{n(y0 + r)} {arc} {n(x0 + r)},{n(y0)} Z')


def mark(left, top, u, radius=CORNER):
    """The tile and the bird, with the upper left corner of the tile at (left, top) and a unit of u pixels.

    The order of the list is the order in which the shapes are painted: tile, body, front, bill, head,
    band, eye, pupil. A later shape covers an earlier one. That is what hides the base of the bill and the
    upper corner of the front under the head, and what puts the pupil on top of the eye. Every shape
    carries a class, so that check_logo.py can find it by name and measure it."""
    def at(point):
        """A point given in units, as the "x,y" in pixels that a path wants."""
        return f'{n(left + point[0] * u)},{n(top + point[1] * u)}'

    def circle(name, centre, r, fill):
        """A circle element from its class, its centre and radius in units, and its colour."""
        return (f'<circle class="{name}" cx="{n(left + centre[0] * u)}" cy="{n(top + centre[1] * u)}" '
                f'r="{n(r * u)}" fill="{fill}"/>')

    side = GRID * u
    throat = throat_point()
    start, upper, tip, lower, end = band_points()
    return [
        f'<path class="tile" d="{tile_path(left, top, side, radius)}" fill="{SEA}"/>',
        # The body: down the back, along the lower edge of the tile, up the outline of the front to the
        # throat. Z closes it with a straight line through the head, and the head is painted over that.
        f'<path class="body" d="M{at(BACK[0])} Q{at(BACK[1])} {at(BACK[2])} L{at(FRONT[1])} '
        f'Q{at(FRONT[0])} {at(throat)} Z" fill="{INK}"/>',
        # The front: the same outline from the throat down, then back up along the inner edge.
        f'<path class="front" d="M{at(throat)} Q{at(FRONT[0])} {at(FRONT[1])} L{at(INNER[1])} '
        f'Q{at(INNER[0])} {at(throat)} Z" fill="{PAPER}"/>',
        f'<path class="bill" d="M{at(BILL[0])} L{at(BILL[1])} L{at(BILL[2])} Z" fill="{PAPER}" '
        f'stroke="{PAPER}" stroke-width="{n(BILL_ROUND * u)}" stroke-linejoin="round"/>',
        circle('head', HEAD, HEAD_R, INK),
        # The band. Z closes it with a chord of the eye, which the eye then covers.
        f'<path class="band" d="M{at(start)} Q{at(upper)} {at(tip)} Q{at(lower)} {at(end)} Z" fill="{EYE}"/>',
        circle('eye', EYE_AT, EYE_R, EYE),
        circle('pupil', EYE_AT, PUPIL_R, INK),
    ]


def mono_mark(left, top, u, fill):
    """The bird in one colour and without the tile, in the same frame of 16 units.

    One colour means that nothing can be painted over anything else, so the picture is built from solid
    pieces and holes:
      - the back, solid, up to the edge where the pale front would begin;
      - a line MONO_LINE units wide along the outline of the front, which closes the open front;
      - the bill, solid;
      - the head, with the eye and its band cut out of it as one hole;
      - the pupil, put back into the hole as a dot.
    The hole needs the eye and the band as one outline: along the upper edge of the band to the tip, back
    along the lower edge, then around the eye the long way to where the band began. fill-rule="evenodd"
    makes the second outline of a path a hole in the first."""
    def at(point):
        """A point given in units, as the "x,y" in pixels that a path wants."""
        return f'{n(left + point[0] * u)},{n(top + point[1] * u)}'

    throat = throat_point()
    start, upper, tip, lower, end = band_points()
    head_r, eye_r = n(HEAD_R * u), n(EYE_R * u)
    west, east = (HEAD[0] - HEAD_R, HEAD[1]), (HEAD[0] + HEAD_R, HEAD[1])
    # The line along the front: its outer edge is the outline of the front, its inner edge the same curve
    # moved MONO_LINE to the left. Its upper end lies inside the head.
    back = (f'M{at(BACK[0])} Q{at(BACK[1])} {at(BACK[2])} L{at(INNER[1])} Q{at(INNER[0])} {at(throat)} Z')
    line = (f'M{at(throat)} Q{at(FRONT[0])} {at(FRONT[1])} L{at((FRONT[1][0] - MONO_LINE, FRONT[1][1]))} '
            f'Q{at((FRONT[0][0] - MONO_LINE, FRONT[0][1]))} {at((throat[0] - MONO_LINE, throat[1]))} Z')
    # A full circle cannot be one arc in SVG, so the head is two half circles: west to east and back.
    circle = f'M{at(west)} A{head_r},{head_r} 0 1 0 {at(east)} A{head_r},{head_r} 0 1 0 {at(west)} Z'
    # From "end" the long way around the eye to "start" is anticlockwise on the screen (sweep flag 0) and
    # more than half a turn (large arc flag 1).
    hole = (f'M{at(start)} Q{at(upper)} {at(tip)} Q{at(lower)} {at(end)} '
            f'A{eye_r},{eye_r} 0 1 0 {at(start)} Z')
    return [
        f'<path class="mono-body" d="{back} {line}" fill="{fill}"/>',
        f'<path class="mono-bill" d="M{at(BILL[0])} L{at(BILL[1])} L{at(BILL[2])} Z" fill="{fill}" '
        f'stroke="{fill}" stroke-width="{n(BILL_ROUND * u)}" stroke-linejoin="round"/>',
        f'<path class="mono-head" fill-rule="evenodd" d="{circle} {hole}" fill="{fill}"/>',
        f'<circle class="mono-pupil" cx="{n(left + EYE_AT[0] * u)}" cy="{n(top + EYE_AT[1] * u)}" '
        f'r="{n(PUPIL_R * u)}" fill="{fill}"/>',
    ]


# ---------------------------------------------------------------------------------------------------------
# 3. The row of squares on the social preview: FOOT_TEXT in 8-bit ASCII.
#
#    Telemetry is bytes on a wire, so the decoration is the name as bytes. Each letter is eight squares,
#    most significant bit first. A one is a bright square (SEA), a zero a dim one (MUTED). The letter y is
#    0x79, binary 01111001, so the row begins dim, bright, bright, bright, bright, dim, dim, bright.
#    check_logo.py reads the row back, from the drawing and from the pixels of the bitmap.
# ---------------------------------------------------------------------------------------------------------

BIT_CELL = 8     # side of one square, in pixels of the social preview
BIT_GAP = 4      # space between two squares of the same byte
BYTE_GAP = 14    # space between the last square of a byte and the first of the next: wider, so that the
#                  row falls into groups of eight and the letters can be counted


def bits_of(text):
    """The bytes of a text in ASCII, each as a list of eight bits, most significant bit first.

    encode('ascii') raises UnicodeEncodeError for a letter outside ASCII. That is wanted: a letter that
    needs two bytes would break the rule of one group of eight squares per letter without any warning."""
    return [[(byte >> (7 - place)) & 1 for place in range(8)] for byte in text.encode('ascii')]


def strip_width(text):
    """Width in pixels of the row of squares for a text."""
    count = len(bits_of(text))
    return count * (8 * BIT_CELL + 7 * BIT_GAP) + (count - 1) * BYTE_GAP


def bit_strip(text, centre_x, top):
    """The row of squares, centred on centre_x, its upper edge at top. The group carries the class
    "bit-strip", which is what check_logo.py looks for; the fill of a square is its bit."""
    x = centre_x - strip_width(text) / 2
    parts = ['<g class="bit-strip">']
    for byte in bits_of(text):
        for bit in byte:
            parts.append(f'<rect x="{n(x)}" y="{n(top)}" width="{BIT_CELL}" height="{BIT_CELL}" '
                         f'fill="{SEA if bit else MUTED}"/>')
            x += BIT_CELL + BIT_GAP
        # The loop above has already added one BIT_GAP after the last square of the byte.
        x += BYTE_GAP - BIT_GAP
    parts.append('</g>')
    return parts


# ---------------------------------------------------------------------------------------------------------
# 4. Letters as outlines.
#
#    hb-shape (HarfBuzz) decides which glyphs a text becomes and how far each one advances, kerning
#    included. fontTools then hands out the outline of each glyph, and a transform puts it in place: font
#    coordinates grow upwards and are counted in font units, SVG coordinates grow downwards and are pixels.
# ---------------------------------------------------------------------------------------------------------

_FONTS = {}


def find_font(default_path, face, override=None):
    """The file of a typeface: the path given on the command line, else the Ubuntu path when it exists,
    else the file fontconfig has for the family and style in face.

    fc-match always answers, with some other font when the one asked for is not installed. Its answer
    therefore counts only when it names the family and the style that were asked for."""
    family, style = face
    if override:
        if not os.path.isfile(override):
            raise SystemExit(f'font file not found: {override}')
        return override
    if os.path.isfile(default_path):
        return default_path
    if shutil.which('fc-match'):
        answer = subprocess.run(['fc-match', '-f', '%{family}|%{style}|%{file}', f'{family}:style={style}'],
                                capture_output=True, text=True).stdout
        families, styles, path = (answer.split('|') + ['', '', ''])[:3]
        if family in families.split(',') and style in styles.split(',') and os.path.isfile(path):
            return path
    raise SystemExit(f'{family} {style} is not installed: install it, or pass its file with '
                     f'--wordmark-font or --text-font (see the top of this file)')


def load_font(path):
    """Opens a font file once and keeps it: the same two fonts are used for every output."""
    if path not in _FONTS:
        if not os.path.isfile(path):
            raise SystemExit(f'font file not found: {path} (see the list of packages at the top of this file)')
        _FONTS[path] = TTFont(path)
    return _FONTS[path]


def shape(font_path, text):
    """Glyph numbers, advances and offsets for a line of text, as HarfBuzz computes them."""
    if shutil.which('hb-shape') is None:
        raise SystemExit('hb-shape not found: install libharfbuzz-bin (it places the letters, kerning included)')
    result = subprocess.run(['hb-shape', '--output-format=json', '--no-glyph-names', font_path, text],
                            check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def glyph_bounds(font_path, letter):
    """The box around the outline of one letter, in font units: (x_min, y_min, x_max, y_max), with y
    counted upward from the baseline."""
    font = load_font(font_path)
    glyph_set = font.getGlyphSet()
    pen = BoundsPen(glyph_set)
    glyph_set[font.getBestCmap()[ord(letter)]].draw(pen)
    return pen.bounds


def stem_width(font_path):
    """Thickness of a vertical stroke in font units, measured as the width of the lower-case l. That holds
    for a typeface whose l is a plain stroke, as in Dosis; for one whose l has a foot or a tail, replace
    this measurement before trusting WORDMARK_STEM."""
    bounds = glyph_bounds(font_path, 'l')
    return bounds[2] - bounds[0]


def x_height(font_path):
    """Height of the small letters in font units, measured as the top of the lower-case x, a letter with a
    flat top. The font file also states an x-height, but a measured outline is what the eye sees."""
    return glyph_bounds(font_path, 'x')[3]


def wordmark_size(u):
    """Font size in pixels at which a stroke of the wordmark is WORDMARK_STEM units of u pixels thick."""
    return WORDMARK_STEM * u * load_font(WORDMARK_FONT)['head'].unitsPerEm / stem_width(WORDMARK_FONT)


def outline_text(font_path, text, size, left, baseline, fill_of, tracking=0.0):
    """A line of text as SVG paths, one path per colour.

    size is the font size in pixels, left the pen position of the first letter, baseline its y, and
    fill_of(i) the colour of the letter at position i of the text. tracking is extra space after every
    letter, in pixels. Returns (elements, bounds) where bounds is (x_min, y_min, x_max, y_max) of the ink."""
    font = load_font(font_path)
    glyph_set = font.getGlyphSet()
    order = font.getGlyphOrder()
    scale = size / font['head'].unitsPerEm
    pen_x = left
    by_fill = {}
    box = None
    for glyph in shape(font_path, text):
        name = order[glyph['g']]
        # y is negated: one transform both scales the glyph and turns it the right way up for SVG.
        transform = (scale, 0, 0, -scale, pen_x + glyph['dx'] * scale, baseline - glyph['dy'] * scale)
        path_pen = SVGPathPen(glyph_set, ntos=n)
        glyph_set[name].draw(TransformPen(path_pen, transform))
        commands = path_pen.getCommands()
        if commands:   # a space has no outline
            by_fill.setdefault(fill_of(glyph['cl']), []).append(commands)
            bounds_pen = BoundsPen(glyph_set)
            glyph_set[name].draw(TransformPen(bounds_pen, transform))
            b = bounds_pen.bounds
            box = b if box is None else (min(box[0], b[0]), min(box[1], b[1]), max(box[2], b[2]), max(box[3], b[3]))
        pen_x += glyph['ax'] * scale + tracking
    parts = [f'<path class="letters" fill="{fill}" d="{" ".join(ds)}"/>' for fill, ds in by_fill.items()]
    return parts, box


def text_width(font_path, text, size, tracking=0.0):
    """Measures a line of text at a size without drawing it anywhere. Returns the width of its ink, the
    distance from the pen position to where the ink starts, and how far the ink rises above the baseline."""
    _, box = outline_text(font_path, text, size, 0, 0, lambda i: INK, tracking)
    return box[2] - box[0], box[0], -box[1]


# ---------------------------------------------------------------------------------------------------------
# 5. The pictures. Each builder returns (width, height, elements, title, description); document() turns
#    that into a file, and build_sheet() places several of them side by side for the preview.
# ---------------------------------------------------------------------------------------------------------

THEMES = {
    # name: the colour of the letters. The tile is the same in both: it brings its own background.
    'light': INK,     # for light backgrounds
    'dark': PAPER,    # for dark backgrounds
}
MARK_DESC = ('A yellow-eyed penguin seen from the side, head and shoulders, on a slate blue tile: navy head '
             'and back, off-white front and bill. The eye is yellow, and a yellow band trails from it toward '
             'the back of the head.')
MONO_DESC = ('A yellow-eyed penguin seen from the side, head and shoulders, in one colour: the eye and the '
             'band behind it are cut out of the head.')


def build_tile(side=512, radius=CORNER):
    """The mark: the bird on its tile, the app-icon form, side pixels to the side.

    radius is the corner radius as a part of the side. 0 gives a square that fills the whole image, which
    is what a site wants that rounds or circles avatars itself. The same drawing serves every size: a
    16 pixel icon is this picture with a unit of one pixel, which section 2 was laid out for."""
    return side, side, mark(0, 0, side / GRID, radius), f'{NAME} mark', MARK_DESC


def build_mono(side=512, fill='currentColor'):
    """The mark in one colour, without the tile. currentColor takes the text colour of whatever page or
    program places the file; on its own, a viewer draws it black."""
    return side, side, mono_mark(0, 0, side / GRID, fill), f'{NAME} mark, one colour', MONO_DESC


# Proportions of the lockup, in units of the mark.
LOCKUP_SPACE = 4.5      # between the tile and the first letter
LOCKUP_TRACKING = 0.2   # extra space after every letter: heavy letters want a little air


def build_lockup(theme, u=10):
    """Tile and wordmark side by side, with the tile flush to the left, upper and lower edge of the
    picture, so that it lines up with the text column of a page it is placed on.

    The letters are centred on the tile by their small letters: the middle of the x-height is level with
    the middle of the tile. In Dosis ExtraBold the l rises 0.266 of the font size above that band and the
    tail of the y hangs 0.217 below it, so the name as a whole sits within a hair of the middle as well."""
    ink = THEMES[theme]
    side = GRID * u
    body = mark(0, 0, u)
    size = wordmark_size(u)
    x_high = x_height(WORDMARK_FONT) * size / load_font(WORDMARK_FONT)['head'].unitsPerEm
    baseline = side / 2 + x_high / 2
    start = side + LOCKUP_SPACE * u
    # The first letter has a small side bearing; taking it off makes LOCKUP_SPACE the visible distance.
    _, bearing, _ = text_width(WORDMARK_FONT, NAME, size, LOCKUP_TRACKING * u)
    letters, box = outline_text(WORDMARK_FONT, NAME, size, start - bearing, baseline, lambda i: ink,
                                LOCKUP_TRACKING * u)
    body += letters
    # Half a unit of air after the last letter, then rounded up to a whole number, so that the file and
    # the bitmaps made from it have whole sizes.
    width = math.ceil(box[2] + 0.5 * u)
    return width, side, body, NAME, f'The name {NAME} beside its mark. ' + MARK_DESC


def build_social(width=1280, height=640):
    """The social preview: what a link to the repository shows on other sites. Stacked and centred, so
    that a site which crops the picture to its middle still shows the mark and most of the name."""
    u = 15
    side = GRID * u
    body = [f'<rect class="card" width="{width}" height="{height}" fill="{INK}"/>']
    top = 60
    body += mark((width - side) / 2, top, u)
    # The wordmark, centred on the ink of its letters and not on their advance widths, with its tallest
    # letter 2.6 units below the tile.
    size = wordmark_size(u)
    w, bearing, rise = text_width(WORDMARK_FONT, NAME, size, LOCKUP_TRACKING * u)
    baseline = top + side + 2.6 * u + rise
    letters, _ = outline_text(WORDMARK_FONT, NAME, size, (width - w) / 2 - bearing, baseline,
                              lambda i: PAPER, LOCKUP_TRACKING * u)
    body += letters
    # One plain line under the name, far enough down to clear the tail of the y.
    tag_size = 30
    tw, tb, _ = text_width(TEXT_FONT, TAGLINE, tag_size)
    tag, _ = outline_text(TEXT_FONT, TAGLINE, tag_size, (width - tw) / 2 - tb, baseline + 5.4 * u, lambda i: SOFT)
    body += tag
    # The foot: FOOT_TEXT as a row of squares, as quiet decoration.
    body += bit_strip(FOOT_TEXT, width / 2, height - 64)
    desc = (f'The {NAME} mark above the name and the line "{TAGLINE}". Along the foot, a row of squares '
            f'that spells {FOOT_TEXT} in 8-bit ASCII, a bright square for a one. ' + MARK_DESC)
    return width, height, body, f'{NAME}: {TAGLINE}', desc


def document(art):
    """A complete SVG file. Title and description are what a screen reader or a search engine reads."""
    width, height, body, title, desc = art
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{n(width)}" height="{n(height)}" '
             f'viewBox="0 0 {n(width)} {n(height)}" role="img" aria-labelledby="title desc">',
             f'<title id="title">{title}</title>', f'<desc id="desc">{desc}</desc>']
    return '\n'.join(lines + body + ['</svg>']) + '\n'


def nested(art, x, y, width):
    """One picture placed inside another at (x, y), scaled to a width: an inner svg element with the
    viewBox of the picture. Returns the element and the height it takes up."""
    w, h, body, _, _ = art
    height = width * h / w
    return (f'<svg x="{n(x)}" y="{n(y)}" width="{n(width)}" height="{n(height)}" viewBox="0 0 {n(w)} {n(h)}">'
            + ''.join(body) + '</svg>'), height


def build_sheet():
    """One picture that shows the set at once on a light and on a dark background, each piece with the
    name of its file under it. It is for looking at the set as a whole; it is not a logo file and nothing
    should link to it."""
    width, half, margin = 1600, 800, 70
    # The two pages of the preview: white, and a near black of the kind dark themes use. The captions are
    # a grey that reads on each. None of these four colours is part of the logo.
    light_bg, dark_bg = '#FFFFFF', '#0D1117'
    caption_fill = {'light': '#57606A', 'dark': '#8B949E'}
    body = ['', '']   # the two background rectangles, filled in at the end when the height is known

    def place(art, x, y, w, label, theme):
        """Puts one picture at (x, y) with a width of w and its caption below. Returns its height."""
        element, h = nested(art, x, y, w)
        body.append(element)
        text, _ = outline_text(TEXT_FONT, label, 13, x, y + h + 22, lambda i: caption_fill[theme])
        body.extend(text)
        return h

    y_after = 0
    for column, theme in enumerate(('light', 'dark')):
        x0 = column * half + margin
        h = place(build_lockup(theme), x0, margin, 620, f'logo-{theme}.svg', theme)
        y = margin + h + 80
        h_mark = place(build_tile(512), x0, y, 190, 'mark.svg', theme)
        # The icon at the sizes it is rendered at, each drawn at its true size.
        x = x0 + 250
        for side in (128, 64, 48, 32, 16):
            place(build_tile(side), x, y + h_mark - side, side, f'{side}', theme)
            x += side + 26
        y_after = max(y_after, y + h_mark + 80)
    h = place(build_social(), margin, y_after, 660, 'social-preview.png (1280 x 640)', 'light')
    # The one-colour mark in the grey of the captions, to show that it takes whatever colour it is given.
    place(build_mono(512, caption_fill['dark']), half + margin, y_after, 190, 'mark-mono.svg', 'dark')
    place(build_tile(512, radius=0), half + margin + 250, y_after, 190, 'png/avatar-512.png', 'dark')
    total = y_after + h + margin
    body[0] = f'<rect width="{half}" height="{n(total)}" fill="{light_bg}"/>'
    body[1] = f'<rect x="{half}" width="{half}" height="{n(total)}" fill="{dark_bg}"/>'
    return width, total, body, f'{NAME} logo set', 'The files of the set on a light and on a dark background.'


# ---------------------------------------------------------------------------------------------------------
# 6. Writing the files.
# ---------------------------------------------------------------------------------------------------------

ICON_SIZES = (16, 32, 48, 64, 128, 256)


def write(path, text):
    """Writes a text file and says so. The line ends are fixed to the Unix kind on every system: the same
    run has to give the same bytes everywhere, or the checksums of the files would depend on the machine."""
    with open(path, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    print('wrote', os.path.relpath(path))


def render(svg_path, png_path, width, height):
    """SVG to PNG at an exact size in pixels with rsvg-convert. Returns False when the program is missing."""
    if shutil.which('rsvg-convert') is None:
        return False
    subprocess.run(['rsvg-convert', '-w', str(width), '-h', str(height), svg_path, '-o', png_path], check=True)
    print('wrote', os.path.relpath(png_path))
    return True


def first_line(command):
    """First line a program prints for its version, or a note that the program is not installed."""
    if shutil.which(command[0]) is None:
        return 'not installed'
    result = subprocess.run(command, capture_output=True, text=True)
    return ((result.stdout or result.stderr).splitlines() or ['no output'])[0].strip()


def build_info():
    """What produced the files: the description in section 1, the programs and the two font files, each
    font with the SHA-256 of its file. It carries no date, so that two runs with the same tools and the
    same description write the same text."""
    lines = [f'name: {NAME}', f'tagline: {TAGLINE}', f'foot text: {FOOT_TEXT}',
             f'colours: ink {INK}, paper {PAPER}, sea {SEA}, eye {EYE}, muted {MUTED}, soft {SOFT}',
             f'python: {sys.version.split()[0]}', f'fontTools: {fontTools.version}',
             f'hb-shape: {first_line(["hb-shape", "--version"])}',
             f'rsvg-convert: {first_line(["rsvg-convert", "--version"])}',
             f'convert: {first_line(["convert", "-version"])}']
    for role, path in (('wordmark font', WORDMARK_FONT), ('text font', TEXT_FONT)):
        font = load_font(path)
        with open(path, 'rb') as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        # Name 6 is the PostScript name of the font and name 5 its version; both are read from the file.
        lines.append(f'{role}: {font["name"].getDebugName(6)}, {font["name"].getDebugName(5)}, '
                     f'{os.path.basename(path)}, sha256 {digest}')
    return '\n'.join(lines) + '\n'


def main():
    """Finds the two fonts, writes the masters, renders the bitmaps and the icon file from them, and writes
    BUILDINFO.txt. Returns the exit status of the program."""
    parser = argparse.ArgumentParser(description='Draw the logo files.')
    parser.add_argument('--out', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'),
                        help='folder to write into (default: the folder above tools/)')
    parser.add_argument('--wordmark-font', help=f'file of {" ".join(WORDMARK_FACE)}, if it is not where Ubuntu puts it')
    parser.add_argument('--text-font', help=f'file of {" ".join(TEXT_FACE)}, if it is not where Ubuntu puts it')
    args = parser.parse_args()
    out = os.path.abspath(args.out)
    # The builders read the two paths from the module, so the resolved files are stored there.
    global WORDMARK_FONT, TEXT_FONT
    WORDMARK_FONT = find_font(WORDMARK_FONT, WORDMARK_FACE, args.wordmark_font)
    TEXT_FONT = find_font(TEXT_FONT, TEXT_FACE, args.text_font)
    os.makedirs(os.path.join(out, 'png', 'sources'), exist_ok=True)

    # The masters.
    masters = {
        'mark.svg': build_tile(512),
        'mark-mono.svg': build_mono(512),
        'logo-light.svg': build_lockup('light'),
        'logo-dark.svg': build_lockup('dark'),
        'social-preview.svg': build_social(),
    }
    for name, art in masters.items():
        write(os.path.join(out, name), document(art))

    # The renders, each as (drawing, bitmap, width, height) in pixels. The lockups are rendered at three
    # times their drawing size for sharp bitmaps. Every icon is rendered straight from mark.svg: the
    # drawing is laid out on 16 units, so it needs no second version for small sizes.
    missing = []
    jobs = [('social-preview.svg', 'social-preview.png', 1280, 640)]
    for theme in ('light', 'dark'):
        w, h = masters[f'logo-{theme}.svg'][:2]
        jobs.append((f'logo-{theme}.svg', f'png/logo-{theme}.png', round(w * 3), round(h * 3)))
    jobs += [('mark.svg', f'png/icon-{side}.png', side, side) for side in ICON_SIZES]
    for src, dst, w, h in jobs:
        if not render(os.path.join(out, src), os.path.join(out, dst), w, h):
            missing.append(dst)

    # Bitmaps that have no master of their own: the avatar is the tile without rounded corners, because
    # sites round or circle avatars themselves, and the preview is the sheet. The drawing behind each of
    # them is kept in png/sources, so that check_logo.py can hold the avatar against the exact drawing it
    # was rendered from.
    extras = [('avatar-512', build_tile(512, radius=0), 'png/avatar-512.png'),
              ('preview', build_sheet(), 'preview.png')]
    for stem, art, png in extras:
        svg_path = os.path.join(out, 'png', 'sources', stem + '.svg')
        write(svg_path, document(art))
        if not render(svg_path, os.path.join(out, png), round(art[0]), round(art[1])):
            missing.append(png)

    # favicon.ico holds the three smallest icons; a browser picks the one that fits.
    ico = os.path.join(out, 'favicon.ico')
    sources = [os.path.join(out, f'png/icon-{side}.png') for side in (16, 32, 48)]
    if shutil.which('convert') and all(os.path.isfile(p) for p in sources):
        subprocess.run(['convert'] + sources + [ico], check=True)
        print('wrote', os.path.relpath(ico))
    else:
        missing.append('favicon.ico')
    if missing:
        print('not rendered (rsvg-convert or convert is missing):', ', '.join(missing))
    write(os.path.join(out, 'BUILDINFO.txt'), build_info())
    return 0


if __name__ == '__main__':
    sys.exit(main())
