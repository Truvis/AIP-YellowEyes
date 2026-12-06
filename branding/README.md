# Branding: Yelloweye

The name and logo of this kit. Status 2026-12-05: the owner of the repository picked the name that day
from four penguin names; `NAME.md` has the list and what was checked for each. Kit v9 carries the name
through the code: the daemon is `yelloweyed`, the loader `ye-kern`, the account `yelloweye`, and the
identifiers begin with `ye_` (`../REVIEW-V9.md`). The Sentinel table kept its name,
`LinuxSensorEvents_CL`, which never had the old one in it.

`preview.png` shows the whole set on a light and on a dark page.

## Why this name

The yellow-eyed penguin, hoiho in Māori, *Megadyptes antipodes*, lives only in New Zealand (sources 3
and 9) and is classed there as Nationally Endangered (sources 1 and 2). It is named for the first thing
anyone notices about it: New Zealand's Department of Conservation calls it "Easily identifiable by the
yellow band around their eyes" (source 3).

- **Penguin.** The mascot of Linux is a penguin, so a penguin says Linux without a word (common
  knowledge, not looked up). This is another bird than that mascot, Tux: a real species, seen from the
  side, in its own colours.
- **Eye.** The sensor watches and does nothing else. `../sensor/README.md` says of it: "It logs only; it
  never blocks anything."
- **Yellow.** One yellow eye can still be told apart at 16 pixels on a tab bar, and it gives the set a
  single colour that means something.

## The files

| File | For |
|---|---|
| `logo-light.svg`, `logo-dark.svg` | Mark and name side by side, for the top of a README. Light is for light pages, dark for dark pages. They differ only in the colour of the letters. |
| `mark.svg` | The mark: the bird on its slate blue tile with round corners. App icon, documentation, slides. |
| `mark-mono.svg` | The bird in one colour, without the tile, as `currentColor`: it takes the text colour of whatever places it, and is black on its own. |
| `social-preview.png` (and `.svg`) | 1280 x 640 pixels: the picture a link to the repository shows on other sites. |
| `favicon.ico` | 16, 32 and 48 pixels in one file. |
| `png/avatar-512.png` | The tile without round corners, for sites that round or circle avatars themselves. |
| `png/icon-16.png` to `png/icon-256.png` | The mark at fixed sizes, each rendered from `mark.svg`. |
| `png/logo-light.png`, `png/logo-dark.png` | The lockups as bitmaps, three times the drawing size (1896 x 480), for places that take no SVG. |
| `png/sources/` | The drawings behind `png/avatar-512.png` and `preview.png`, which have no master of their own. |
| `preview.png` | The set at a glance. Not a logo file; nothing should link to it. |
| `tools/make_logo.py` | Draws every file above from one description. |
| `tools/check_logo.py` | Reads the files back and checks what they say. |
| `BUILDINFO.txt` | The description, the programs and the font files the set was made with. |
| `NAME.md`, `name-check/` | How the name was picked, the script that asked the package registries, and its output. |
| `results/` | The output of the checks described below, as run on 2026-12-05. |
| `SHA256SUMS` | Checksums of every other file in this folder. |

There is no mark without the tile in colour. The front and the bill of the bird are off-white and would
vanish on a white page, so the tile is part of the mark and brings its own background to any page.

## The mark

A penguin seen from the side, head and shoulders, looking to the right: navy head and back, off-white
front and bill, on a slate blue tile. The eye is a yellow disc with a navy pupil, and a yellow band
trails from it toward the back of the head. Nothing else in the set is yellow.

What is taken from the bird and what is not. The guide to New Zealand's birds describes a "pale yellow
uncrested band of feathers passing across the nape and around the eyes", yellow eyes, a slate blue back,
a white front and a long, slender bill in red-brown and pale cream (source 2). The drawing keeps the eye
and the band. It gives the slate blue to the tile and makes the bird navy, with a plain off-white bill:
the dark-above, pale-in-front colouring is what makes a picture this small read as a penguin. A draft
with a slate blue bird on a navy tile was closer to the species and read as a kingfisher.

How it is built. The numbers are in section 2 of `tools/make_logo.py`.

- The tile is 16 units to the side. The icons are 16, 32, 48, 64, 128 and 256 pixels, so a unit is a
  whole number of pixels at each of those sizes.
- The centre of the eye is at (8.5, 5.5), on half units: the middle of a pixel in the 16 pixel icon.
  There the pupil covers about 97 percent of one pixel and the yellow about 91 percent of each of the four
  pixels beside it, so the smallest icon still shows a dark dot in a yellow ring.
- The band meets the circle of the eye on a tangent at both ends, so eye and band are one shape with no
  notch at the join.
- The tile is a path with four arcs and not a `rect` with an `rx` attribute. The two look the same in
  librsvg, pixel for pixel. CairoSVG 2.7.1 draws the round corner of a `rect` as a curve that lies up to
  2.7 percent of the radius inside the quarter circle (source 8, and `results/second-engine.txt`, part 5).
  As a path the tile comes out the same in both.
- In the lockup a stroke of the letters is 1.5 units thick, the radius of the eye, and the small letters
  are centred on the middle of the tile.

The foot of the social preview is a row of 72 squares: the name in 8-bit ASCII, one group of eight per
letter, a bright square for a one. The first group is 01111001, the letter y. Telemetry is bytes on a
wire, so the decoration is the name as bytes.

## Colours

| Name | Value | Used for |
|---|---|---|
| Ink | `#0B2230` | Head and back of the bird, its pupil, the letters on light pages, the background of the social preview |
| Paper | `#F4EFE6` | Front and bill of the bird, the letters on dark pages |
| Sea | `#3D7E9A` | The tile |
| Eye | `#FFC629` | The eye and its band, and nothing else |
| Muted | `#1E465C` | The zeros in the row of squares on the social preview |
| Soft | `#9FB3BF` | The tagline on the social preview |

Contrast, computed by `check_logo.py` with the WCAG 2.2 formula: ink on sea 3.62 to 1, paper on sea 3.94,
eye on ink 10.39, sea on white 4.52, sea on a near-black page (`#0D1117`) 4.19, ink on white 16.33, paper
on near-black 16.52, paper on ink 14.26, soft on ink 7.52. WCAG asks 3 to 1 of graphical objects and of
large text and 4.5 to 1 of other text (source 5); every pair above clears the bar set for it. The tile
blue was chosen to sit between the two colours of the bird and to show on a white and on a near-black
page alike, which is why one tile serves both. Yellow on white would have 1.57 to 1, so the yellow never
touches a page: it always lies on the navy head.

The palette is the project's own. The TachTech house orange `#E87024` is not in it, because the eye has
to be yellow for the name to hold.

## Typefaces

- Name: **Dosis ExtraBold**, version 1.007. Copyright 2011 Edgar Tolentino, Pablo Impallari, Igino Marini.
  SIL Open Font License 1.1, reserved font name "Dosis". Its strokes end in half circles, which suits a
  mark drawn from circles and soft curves.
- Tagline and captions: **IBM Plex Mono Medium**, version 2.3. Copyright 2017-2018 IBM Corporation. SIL
  Open Font License 1.1, reserved font name "Plex".

No font file is in this folder and none is embedded in any output. The letters are in the SVG files as
outlines, so the files look the same on a machine without these fonts. The preamble of the licence says
that it does not extend to a document created with a font (read in `/usr/share/doc/fonts-dosis/copyright`
and `/usr/share/doc/fonts-ibm-plex/copyright` of the Ubuntu packages).

## On GitHub

At the top of the repository's `README.md`, with this folder at the top level of the repository:

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="branding/logo-light.svg">
  <img alt="yelloweye" src="branding/logo-light.svg" width="480">
</picture>
```

`../README.md`, the front page of this repository, begins with this block. It is the `<picture>` pattern of
GitHub's own documentation (source 6). The documentation shows it with absolute addresses; GitHub's blog
shows the same pattern with file names relative to the page, as above (source 10). Not tested on GitHub
from the machine this was made on.

Social preview: repository Settings, then "Social preview", Edit, "Upload an image...", and choose
`social-preview.png`. GitHub asks for a PNG, JPG or GIF under 1 MB and at least 640 by 320 pixels, and
recommends 1280 by 640 (source 7); the file is 1280 x 640 and about 35 kB.

## Changing the name, the tagline or the colours

Section 1 of `tools/make_logo.py` is the description: name, tagline, colours, typefaces. Section 2 holds
the measures of the bird. Section 1 of `tools/check_logo.py` states the same expectations a second time,
on purpose: the two files share nothing, so a slip in one fails a check instead of producing a wrong logo
that both agree on. Edit both, then:

```bash
python3 -I branding/tools/make_logo.py
python3 -I branding/tools/check_logo.py
python3 -I branding/tools/check_logo.py --self-test
```

bash and fish take these lines as written. The tools are Linux tools: they need Python 3 with fontTools
and Pillow, `hb-shape`, `rsvg-convert`, ImageMagick's `convert` and the two fonts. On Ubuntu 24.04 these
are the packages `python3-fonttools python3-pil libharfbuzz-bin librsvg2-bin imagemagick fonts-dosis
fonts-ibm-plex`. On another distribution the font files may be elsewhere: the tool asks fontconfig for
them, and `--wordmark-font FILE` and `--text-font FILE` override that. There is no macOS or Windows
variant; the files in this folder need no tool to be used.

Another name changes the letters and the row of squares, and nothing about the bird. A name that does not
mean a yellow eye wants another bird, which is a new drawing and not an edit to section 1.

## Checks, 2026-12-05

The outputs are in `results/`.

- `check_logo.py`: 102 checks, 102 passed. From the numbers in each SVG file it reads that the bird is
  built as designed: eight parts in their colours and painting order, the eye inside the head with the
  pupil at its centre, the band on a tangent at both ends, the bill to the right, the tile a path. From
  the pixels of every PNG and of the three pictures in `favicon.ico` it reads the bird again at up to
  fifteen places, counts the yellow pixels and requires all of them to lie at the eye. It reads the name
  from the row of squares both ways. It requires every SVG file in the folder to be shapes only, with no
  text element, picture, script, style or link; it holds the colours to the palette and the contrast to
  the numbers above; it checks the sizes of the bitmaps.
- `check_logo.py --self-test`: 28 of 28. Twenty-seven copies of real files, each altered in memory in one
  known way (the pupil moved off centre, the bill made yellow, the head painted before the bill, a square
  of the row flipped, the eye painted over in a bitmap, an icon mirrored, and so on), each fail the check
  meant for them, and the unaltered files pass.
- The self-test found a hole while this set was made. One control came back as missed: it had altered the
  body of the one-colour mark where it meant to alter the head. The control was wrong, and it showed that
  nothing checked that body at all. A check for it and a second control were added.
- Two runs of `make_logo.py` into empty folders gave the same 20 files, byte for byte, and the same files
  as in this folder.
- Both tools were also run with Ubuntu 24.04's own Python 3.12.3, fontTools 4.46.0 and Pillow 10.2.0, the
  packages named above. The drawings and bitmaps came out byte for byte the same; only `BUILDINFO.txt`
  differs, in the two lines that name those versions. The checks gave 102 of 102 and 28 of 28 there too.
- A second SVG program, CairoSVG 2.7.1, which shares no parsing code with librsvg, rendered the same
  drawings (`results/second-engine.txt`). Laid on a white and on a black page, no pixel of any file differs
  between the two by more than 29 of 255 on a channel. The bitmap checks pass on its renders as well, 39 of
  39. It drew the one-colour mark, which has no bitmap in the set, as librsvg does.
- Every size was looked at, the 16, 32 and 48 pixel icons enlarged pixel by pixel, the lockups on white,
  on near-black and on a dim grey page.

## Not checked

- How GitHub and the browsers (Chromium, Firefox, Safari) draw the files. The SVG files use only paths,
  circles and rectangles, which leaves little room for difference, but no browser was run.
- Trademarks. No trademark search was made for the name or for the mark.
- Likeness to existing logos. The bird is an original drawing, made from the description of the species
  in source 2, and it copies no mark known to its author. No image search was run, and other penguin
  marks exist, among them those of bodies that work for this species. Compare before public use.
- Whether the letters spell the name. They are outlines, and the check only sees that outlines in the
  right colour are there. The spelling was read by eye in the renders.
- Taste. Whether the look is right for the project is for its owner to say.

## About the bird

The hoiho is a living, endangered species, and New Zealand's Department of Conservation calls it a
taoka, treasured across the country (source 9). This logo borrows its English name and its look. It
claims no link to the bird's guardians or to any conservation body, and the project should not suggest
one. Te Tautiaki Hoiho, the Yellow-eyed Penguin Trust, is the charity that has worked for the species
since 1987 (source 4).

## Sources

1. Department of Conservation (New Zealand), "Yellow-eyed penguin/hoiho":
   https://www.doc.govt.nz/nature/native-animals/birds/birds-a-z/penguins/yellow-eyed-penguin-hoiho/
2. New Zealand Birds Online, "Yellow-eyed penguin | Hoiho":
   https://nzbirdsonline.org.nz/species/yellow-eyed-penguin
3. Department of Conservation (New Zealand), "Yellow-eyed penguin: UrbanNature in Dunedin":
   https://www.doc.govt.nz/our-work/urbannature/dunedin/yellow-eyed-penguin/
4. Yellow-eyed Penguin Trust, "About the Yellow-eyed Penguin Trust":
   https://www.yellow-eyedpenguin.org.nz/yellow-eyed-penguin-trust/about-the-trust
5. W3C, Understanding WCAG 2.2, success criteria 1.4.11 and 1.4.3:
   https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast and
   https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html
6. GitHub Docs, "Quickstart for writing on GitHub":
   https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/quickstart-for-writing-on-github
7. GitHub Docs, "Customizing your repository's social media preview":
   https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/customizing-your-repositorys-social-media-preview
8. CairoSVG 2.7.1 as packaged by Ubuntu 24.04 (`python3-cairosvg`), file `cairosvg/shapes.py`, function
   `rect`: read on the machine this was made on, and measured there.
9. Department of Conservation (New Zealand), "A strategy to support the health of hoiho/yellow-eyed
   penguin": https://www.doc.govt.nz/hoiho-recovery
10. The GitHub Blog, "How to make your images in Markdown on GitHub adjust for dark mode and light mode":
    https://github.blog/developer-skills/github/how-to-make-your-images-in-markdown-on-github-adjust-for-dark-mode-and-light-mode/
