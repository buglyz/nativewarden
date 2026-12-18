//! Reading the QR codes in a picture of the screen.
//!
//! A website that sets up two-step login often shows its authenticator key only as a QR code. A
//! shell lets the user select the area of the screen that shows the code, captures it, and
//! hands the pixels over as a [`Picture`]; finding the codes in it and reading what they say
//! happens here, so every shell reads them alike.
//!
//! A code on a screen is not like one in a photograph. It stands upright and square to the
//! pixels, but a page may draw it with squares only two or three pixels wide, scaled by a factor
//! that is not a whole number, with soft edges. `rqrr`, which works out what a code says, looks
//! for codes the way a camera needs: at any angle. That search misses many codes as small as
//! these, and its work grows so steeply with the number of things in a picture that look like
//! the corner of a code that a page could keep it busy for minutes. So the search is done here
//! instead, for upright codes only, measuring to a fraction of a pixel and doing a bounded
//! amount of work, and `rqrr` is given the squares of each code found.

use std::borrow::Cow;

use rqrr::{BitGrid, Grid};
use zeroize::Zeroize;

/// What an area of the screen shows, as a shell captured it.
///
/// Reading a QR code takes only how bright each pixel is, so that is all a picture keeps. A screen
/// may be showing secrets, so a picture intentionally does not implement `Debug` and wipes its
/// pixels when dropped.
pub struct Picture {
    width: usize,
    height: usize,
    /// Brightness of every pixel, row by row from the top: 0 is black and 255 is white.
    brightness: Vec<u8>,
}

impl Drop for Picture {
    fn drop(&mut self) {
        self.brightness.zeroize();
    }
}

/// Which way round a QR code is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drawn {
    /// Dark squares on a light background, as nearly every code is.
    DarkOnLight,
    /// Light squares on a dark background, as some pages draw theirs in dark mode.
    LightOnDark,
}

impl Picture {
    /// Makes a picture from 32-bit pixels, each stored as blue, green, red, and alpha bytes in
    /// that order. `pixels` holds `height` rows from the top, each starting `stride` bytes after
    /// the one before it and holding `width` pixels; any bytes between rows are ignored, as is
    /// alpha.
    ///
    /// Returns `None` if the picture is empty or `pixels` is shorter than
    /// [`Picture::bytes_of`] its size.
    pub fn from_bgra(pixels: &[u8], width: usize, height: usize, stride: usize) -> Option<Self> {
        if pixels.len() < Self::bytes_of(width, height, stride)? {
            return None;
        }
        let row = width * 4;
        let mut brightness = Vec::with_capacity(width.checked_mul(height)?);
        for line in pixels.chunks(stride).take(height) {
            let (pixels, _) = line[..row].as_chunks::<4>();
            brightness.extend(pixels.iter().map(|&[blue, green, red, _]| {
                let [blue, green, red] = [blue, green, red].map(u32::from);
                // Rec. 601 luma in integers; the weights add up to 256.
                ((red * 77 + green * 150 + blue * 29) >> 8) as u8
            }));
        }
        Some(Self {
            width,
            height,
            brightness,
        })
    }

    /// Returns how many bytes of pixels [`Picture::from_bgra`] reads for a picture of this size:
    /// every row but the last in full, and the pixels of the last. Returns `None` if no picture
    /// has this size, because it is empty, its rows overlap, or it is larger than memory.
    pub fn bytes_of(width: usize, height: usize, stride: usize) -> Option<usize> {
        let row = width.checked_mul(4)?;
        if width == 0 || height == 0 || stride < row {
            return None;
        }
        stride.checked_mul(height - 1)?.checked_add(row)
    }

    /// Returns the text of every QR code in the picture that is drawn the given way round,
    /// stands upright, and can be read. A code that holds something other than text is left
    /// out.
    pub(crate) fn codes(&self, drawn: Drawn) -> Vec<String> {
        Page::of(self, drawn).codes()
    }
}

/// The side of the square blocks a picture is sorted into dark and light by, in pixels.
const BLOCK: usize = 32;

/// How far apart the darkest and lightest shades around a pixel must be for the middle between
/// them to tell dark from light. Where they are closer the picture is flat there, and a pixel is
/// dark if it is darker than middle gray.
const FLAT: u8 = 48;

/// The most corner squares looked into in one picture. A screen with a few codes has three for
/// each; the limit bounds the work on a picture made to have thousands, as a page could be.
const MOST_EYES: usize = 192;

/// A picture sorted into dark and light pixels.
struct Page<'a> {
    width: usize,
    height: usize,
    /// How bright each pixel is, the other way round for [`Drawn::LightOnDark`], so that the
    /// squares of a code are always the dark ones.
    shades: Cow<'a, [u8]>,
    /// The shade below which a pixel is dark, for each block of `BLOCK` pixels square.
    levels: Vec<u8>,
    /// How many blocks there are across the picture.
    across: usize,
    /// Whether each pixel is dark.
    dark: Vec<bool>,
}

impl Drop for Page<'_> {
    fn drop(&mut self) {
        if let Cow::Owned(shades) = &mut self.shades {
            shades.zeroize();
        }
        self.dark.zeroize();
    }
}

/// One of the three corner squares of a QR code: a dark square, three of the code's squares wide,
/// inside a light ring inside a dark ring, each one wide. All in pixels, where a pixel spans from
/// its number to the next.
#[derive(Clone, Copy)]
struct Eye {
    left: f32,
    right: f32,
    top: f32,
    bottom: f32,
}

impl Eye {
    fn x(&self) -> f32 {
        (self.left + self.right) / 2.0
    }

    fn y(&self) -> f32 {
        (self.top + self.bottom) / 2.0
    }

    /// How wide one square of the code is, as an eye is seven wide and seven tall.
    fn square(&self) -> f32 {
        (self.right - self.left + self.bottom - self.top) / 14.0
    }

    fn holds(&self, x: f32, y: f32) -> bool {
        (self.left..=self.right).contains(&x) && (self.top..=self.bottom).contains(&y)
    }
}

/// The direction of a line of pixels.
#[derive(Clone, Copy)]
enum Along {
    Row,
    Column,
}

/// Whether five runs of dark, light, dark, light, and dark pixels are as long as those through
/// the middle of an [`Eye`]: 1, 1, 3, 1, and 1 squares.
fn like_an_eye(runs: &[usize; 5]) -> bool {
    let all: usize = runs.iter().sum();
    if all < 7 || runs.contains(&0) {
        return false;
    }
    let square = all as f32 / 7.0;
    // Half a square either way, as ZXing allows, and half a pixel for the soft edge of a square
    // only two pixels wide.
    let slack = square / 2.0 + 0.5;
    let near = |run: usize, squares: f32| (run as f32 - square * squares).abs() < slack * squares;
    near(runs[0], 1.0)
        && near(runs[1], 1.0)
        && near(runs[2], 3.0)
        && near(runs[3], 1.0)
        && near(runs[4], 1.0)
}

/// Whether two measures of the same eye agree, one across it and one down it.
fn alike(one: usize, other: usize) -> bool {
    one.abs_diff(other) * 5 <= one.max(other) * 2 + 5
}

impl<'a> Page<'a> {
    fn of(picture: &'a Picture, drawn: Drawn) -> Self {
        let (width, height) = (picture.width, picture.height);
        let shades: Cow<[u8]> = match drawn {
            Drawn::DarkOnLight => Cow::Borrowed(&picture.brightness),
            Drawn::LightOnDark => {
                Cow::Owned(picture.brightness.iter().map(|shade| !shade).collect())
            }
        };
        let across = width.div_ceil(BLOCK);
        let down = height.div_ceil(BLOCK);

        // The darkest and lightest shade in each block.
        let mut spans = vec![(u8::MAX, u8::MIN); across * down];
        for (y, row) in shades.chunks_exact(width).enumerate() {
            let spans = &mut spans[(y / BLOCK) * across..][..across];
            for (span, block) in spans.iter_mut().zip(row.chunks(BLOCK)) {
                for &shade in block {
                    span.0 = span.0.min(shade);
                    span.1 = span.1.max(shade);
                }
            }
        }
        // A pixel is dark if it is nearer the darkest shade around it than the lightest, taking
        // in the blocks next to its own. That keeps the soft edge of a square where it is, which
        // a level drawn from an average would move.
        let mut levels = Vec::with_capacity(spans.len());
        for y in 0..down {
            for x in 0..across {
                let (mut darkest, mut lightest) = (u8::MAX, u8::MIN);
                for beside in y.saturating_sub(1)..(y + 2).min(down) {
                    let beside = &spans[beside * across..][..across];
                    for span in &beside[x.saturating_sub(1)..(x + 2).min(across)] {
                        darkest = darkest.min(span.0);
                        lightest = lightest.max(span.1);
                    }
                }
                let apart = lightest - darkest;
                levels.push(if apart < FLAT {
                    128
                } else {
                    darkest + apart / 2 + apart % 2
                });
            }
        }
        let mut dark = Vec::with_capacity(width * height);
        for (y, row) in shades.chunks_exact(width).enumerate() {
            let levels = &levels[(y / BLOCK) * across..][..across];
            for (level, block) in levels.iter().zip(row.chunks(BLOCK)) {
                dark.extend(block.iter().map(|shade| shade < level));
            }
        }
        Self {
            width,
            height,
            shades,
            levels,
            across,
            dark,
        }
    }

    /// The shade below which the pixel at (`x`, `y`) is dark, as a shade between two whole ones.
    fn level(&self, x: usize, y: usize) -> f32 {
        f32::from(self.levels[(y / BLOCK) * self.across + x / BLOCK]) - 0.5
    }

    /// The shade at any point of the picture, between the middles of the pixels around it.
    fn shade(&self, x: f32, y: f32) -> f32 {
        let x = (x - 0.5).clamp(0.0, (self.width - 1) as f32);
        let y = (y - 0.5).clamp(0.0, (self.height - 1) as f32);
        let (left, top) = (x as usize, y as usize);
        let (right, bottom) = (
            (left + 1).min(self.width - 1),
            (top + 1).min(self.height - 1),
        );
        let (across, down) = (x - left as f32, y - top as f32);
        let at = |x: usize, y: usize| f32::from(self.shades[y * self.width + x]);
        let upper = at(left, top) * (1.0 - across) + at(right, top) * across;
        let lower = at(left, bottom) * (1.0 - across) + at(right, bottom) * across;
        upper * (1.0 - down) + lower * down
    }

    /// How many pixels the row or column through (`x`, `y`) has, and how far apart they are in
    /// [`Page::dark`] and [`Page::shades`], and where its first one is.
    fn line(&self, x: usize, y: usize, along: Along) -> Line {
        match along {
            Along::Row => Line {
                length: self.width,
                first: y * self.width,
                apart: 1,
            },
            Along::Column => Line {
                length: self.height,
                first: x,
                apart: self.width,
            },
        }
    }

    /// Measures the five runs of dark, light, dark, light, and dark pixels along a row or a
    /// column through (`x`, `y`), which is in the middle one. Returns them and where the first
    /// begins, or `None` if the pixel is light, a run is missing, or one is longer than `most`.
    fn runs_through(
        &self,
        x: usize,
        y: usize,
        along: Along,
        most: usize,
    ) -> Option<([usize; 5], usize)> {
        let line = self.line(x, y, along);
        let dark = |at: usize| self.dark[line.place(at)];
        let from = match along {
            Along::Row => x,
            Along::Column => y,
        };
        if !dark(from) {
            return None;
        }
        // Walks back from `end` over pixels that are dark, or that are light, to where that run
        // begins.
        let back = |end: usize, wanted: bool| {
            let mut begin = end;
            while begin > 0 && dark(begin - 1) == wanted && end - begin <= most {
                begin -= 1;
            }
            (begin < end && end - begin <= most).then_some(begin)
        };
        let forth = |begin: usize, wanted: bool| {
            let mut end = begin;
            while end < line.length && dark(end) == wanted && end - begin <= most {
                end += 1;
            }
            (begin < end && end - begin <= most).then_some(end)
        };
        let middle = back(from + 1, true)?;
        let ring = back(middle, false)?;
        let first = back(ring, true)?;
        let past_middle = forth(from, true)?;
        let past_ring = forth(past_middle, false)?;
        let last = forth(past_ring, true)?;
        Some((
            [
                ring - first,
                middle - ring,
                past_middle - middle,
                past_ring - past_middle,
                last - past_ring,
            ],
            first,
        ))
    }

    /// Finds where the outer edges of an eye are along a row or a column through (`x`, `y`), a
    /// pixel of its middle square, to a fraction of a pixel. A soft edge is where the shade
    /// crosses from light to dark, between two pixels. The three lines nearest the middle are
    /// measured and averaged.
    fn edges(&self, x: usize, y: usize, along: Along, most: usize) -> Option<(f32, f32)> {
        let (mut begins, mut ends, mut lines) = (0.0, 0.0, 0.0);
        for beside in [-1isize, 0, 1] {
            let (x, y) = match along {
                Along::Row => (Some(x), y.checked_add_signed(beside)),
                Along::Column => (x.checked_add_signed(beside), Some(y)),
            };
            let (Some(x), Some(y)) = (x, y) else { continue };
            if x >= self.width || y >= self.height {
                continue;
            }
            let Some((runs, begin)) = self.runs_through(x, y, along, most) else {
                continue;
            };
            if !like_an_eye(&runs) {
                continue;
            }
            let line = self.line(x, y, along);
            let end = begin + runs.iter().sum::<usize>();
            let shade = |at: usize| f32::from(self.shades[line.place(at)]);
            let level = match along {
                Along::Row => self.level(begin, y),
                Along::Column => self.level(x, begin),
            };
            // How far from the middle of a light pixel towards the middle of the dark one next
            // to it the shade crosses the level.
            let crossing =
                |light: f32, dark: f32| ((light - level) / (light - dark)).clamp(0.0, 1.0);
            begins += match begin {
                0 => 0.0,
                _ => begin as f32 - 0.5 + crossing(shade(begin - 1), shade(begin)),
            };
            ends += match end {
                end if end == line.length => end as f32,
                _ => end as f32 + 0.5 - crossing(shade(end), shade(end - 1)),
            };
            lines += 1.0;
        }
        (lines > 0.0).then(|| (begins / lines, ends / lines))
    }

    /// Looks for an eye around (`x`, `y`), a pixel that a row had the five runs of one through,
    /// `wide` pixels in all.
    fn eye_at(&self, x: usize, y: usize, wide: usize) -> Option<Eye> {
        let most = wide * 2;
        let (down, top) = self.runs_through(x, y, Along::Column, most)?;
        let tall: usize = down.iter().sum();
        if !like_an_eye(&down) || !alike(tall, wide) {
            return None;
        }
        // Measure again through the middle of what was found, as the row may have crossed the
        // middle square near its top or bottom.
        let y = top + down[0] + down[1] + down[2] / 2;
        let (across, left) = self.runs_through(x, y, Along::Row, most)?;
        if !like_an_eye(&across) || !alike(across.iter().sum(), tall) {
            return None;
        }
        let x = left + across[0] + across[1] + across[2] / 2;
        let (left, right) = self.edges(x, y, Along::Row, most)?;
        let (top, bottom) = self.edges(x, y, Along::Column, most)?;
        Some(Eye {
            left,
            right,
            top,
            bottom,
        })
    }

    /// Finds the eyes in the picture, by looking along every row for the runs through one.
    fn eyes(&self) -> Vec<Eye> {
        let mut eyes: Vec<Eye> = Vec::new();
        for (y, row) in self.dark.chunks_exact(self.width).enumerate() {
            let mut look = |runs: &[usize; 5], end: usize| {
                if eyes.len() == MOST_EYES || !like_an_eye(runs) {
                    return;
                }
                let x = end - runs[4] - runs[3] - runs[2] + runs[2] / 2;
                let known = eyes
                    .iter()
                    .any(|eye| eye.holds(x as f32 + 0.5, y as f32 + 0.5));
                if !known && let Some(eye) = self.eye_at(x, y, runs.iter().sum()) {
                    eyes.push(eye);
                }
            };
            // The last five runs, of which the first, third, and fifth are dark, and which of
            // them is being counted.
            let mut runs = [0usize; 5];
            let mut counting = 0;
            for (x, &dark) in row.iter().enumerate() {
                if dark == (counting % 2 == 0) {
                    runs[counting] += 1;
                } else if counting < 4 {
                    counting += 1;
                    runs[counting] += 1;
                } else {
                    // The fifth run has ended. Go on with its last three as the first three of
                    // the next five.
                    look(&runs, x);
                    runs = [runs[2], runs[3], runs[4], 1, 0];
                    counting = 3;
                }
            }
            if counting == 4 {
                look(&runs, self.width);
            }
        }
        eyes
    }

    /// Reads every code: three eyes that stand in a square corner make one.
    fn codes(&self) -> Vec<String> {
        let eyes = self.eyes();
        let mut codes = Vec::new();
        for corner in &eyes {
            for beside in &eyes {
                for below in &eyes {
                    if let Some(code) = self.read(corner, beside, below) {
                        codes.push(code);
                    }
                }
            }
        }
        codes
    }

    /// Reads the code whose top left eye is `corner`, top right eye `beside`, and bottom left eye
    /// `below`, if they are placed as the eyes of one code are and what lies between them is
    /// one.
    fn read(&self, corner: &Eye, beside: &Eye, below: &Eye) -> Option<String> {
        let square = (corner.square() + beside.square() + below.square()) / 3.0;
        let same_size = |eye: &Eye| (eye.square() - square).abs() <= square / 4.0 + 0.5;
        let across = beside.x() - corner.x();
        let down = below.y() - corner.y();
        // The smallest code is 21 squares wide, which puts the middles of its eyes 14 apart.
        let placed = across >= square * 12.0
            && down >= square * 12.0
            && (beside.y() - corner.y()).abs() <= square
            && (below.x() - corner.x()).abs() <= square
            && (across - down).abs() <= square + 1.0;
        if !placed || ![corner, beside, below].into_iter().all(same_size) {
            return None;
        }
        let left = (corner.left + below.left) / 2.0;
        let top = (corner.top + beside.top) / 2.0;
        let (wide, tall) = (beside.right - left, below.bottom - top);
        // A code is 21 squares wide in version 1 and four wider in each version after it. The
        // width of an eye says how many that is to within a square or so, which is not always
        // enough for a large code; the versions on either side are tried too, and only the
        // right one passes the code's own error correction.
        let version = (((wide + tall) / 2.0 / square - 17.0) / 4.0).round() as isize;
        [version, version - 1, version + 1]
            .into_iter()
            .filter(|version| (1..=40).contains(version))
            .find_map(|version| {
                let side = version as usize * 4 + 17;
                let step = (wide / side as f32, tall / side as f32);
                let mut dark = Vec::with_capacity(side * side);
                for row in 0..side {
                    for column in 0..side {
                        let x = left + (column as f32 + 0.5) * step.0;
                        let y = top + (row as f32 + 0.5) * step.1;
                        // The middle of the square and four points halfway to its edges.
                        let shade = (self.shade(x, y)
                            + self.shade(x - step.0 / 4.0, y)
                            + self.shade(x + step.0 / 4.0, y)
                            + self.shade(x, y - step.1 / 4.0)
                            + self.shade(x, y + step.1 / 4.0))
                            / 5.0;
                        let within =
                            |at: f32, length: usize| (at.max(0.0) as usize).min(length - 1);
                        dark.push(
                            shade < self.level(within(x, self.width), within(y, self.height)),
                        );
                    }
                }
                let (_, text) = Grid::new(Squares { side, dark }).decode().ok()?;
                Some(text)
            })
    }
}

/// A row or a column of a [`Page`].
struct Line {
    /// How many pixels it has.
    length: usize,
    /// Where its first pixel is among the page's.
    first: usize,
    /// How far apart its pixels are among the page's.
    apart: usize,
}

impl Line {
    /// Where its pixel `at` is among the page's.
    fn place(&self, at: usize) -> usize {
        self.first + at * self.apart
    }
}

/// The squares of one QR code, read from a picture.
struct Squares {
    side: usize,
    /// Whether each square is dark, row by row.
    dark: Vec<bool>,
}

impl Drop for Squares {
    fn drop(&mut self) {
        // The squares of a code are what it says, which may be a key.
        self.dark.zeroize();
    }
}

impl BitGrid for Squares {
    fn size(&self) -> usize {
        self.side
    }

    fn bit(&self, y: usize, x: usize) -> bool {
        self.dark[y * self.side + x]
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use qrcode::{Color, QrCode};

    /// A screen to draw QR codes on, in the pixel layout shells capture.
    pub(crate) struct Canvas {
        pub(crate) width: usize,
        pub(crate) height: usize,
        /// Bytes from the start of one row to the start of the next; more than the pixels need,
        /// as captured rows are often padded.
        pub(crate) stride: usize,
        pub(crate) pixels: Vec<u8>,
    }

    impl Canvas {
        /// A screen of one color, given as `[blue, green, red]`.
        pub(crate) fn new(width: usize, height: usize, color: [u8; 3]) -> Self {
            let stride = width * 4 + 12;
            let mut canvas = Self {
                width,
                height,
                stride,
                pixels: vec![0xAA; stride * height],
            };
            canvas.fill(0, 0, width, height, color);
            canvas
        }

        fn fill(&mut self, left: usize, top: usize, width: usize, height: usize, color: [u8; 3]) {
            for y in top..(top + height).min(self.height) {
                for x in left..(left + width).min(self.width) {
                    let at = y * self.stride + x * 4;
                    self.pixels[at..at + 3].copy_from_slice(&color);
                    self.pixels[at + 3] = 0xFF;
                }
            }
        }

        /// Scatters short dark bars over the screen, like the text of a page.
        pub(crate) fn with_writing(mut self) -> Self {
            let mut seed = 0x2545_F491u32;
            let mut next = move |below: usize| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as usize % below
            };
            for line in (8..self.height.saturating_sub(12)).step_by(18) {
                let mut x = 8;
                while x + 60 < self.width {
                    let long = 6 + next(48);
                    self.fill(x, line, long, 2 + next(8), [40, 40, 40]);
                    x += long + 4 + next(10);
                }
            }
            self
        }

        /// Draws a QR code saying `text` with its top left corner at (`left`, `top`), each of
        /// its squares `scale` pixels wide, in the two colors given, with the usual quiet margin
        /// around it.
        pub(crate) fn draw(
            &mut self,
            text: &str,
            left: usize,
            top: usize,
            scale: usize,
            dark: [u8; 3],
            light: [u8; 3],
        ) {
            let code = QrCode::new(text).expect("the text should fit in a QR code");
            let side = code.width();
            let margin = 4 * scale;
            self.fill(
                left,
                top,
                side * scale + 2 * margin,
                side * scale + 2 * margin,
                light,
            );
            for y in 0..side {
                for x in 0..side {
                    if code[(x, y)] == Color::Dark {
                        self.fill(
                            left + margin + x * scale,
                            top + margin + y * scale,
                            scale,
                            scale,
                            dark,
                        );
                    }
                }
            }
        }

        /// The screen as a browser shows a page it has scaled: `zoom` times the size, each
        /// pixel made of the ones it covers.
        pub(crate) fn scaled(&self, zoom: f32) -> Self {
            let mut scaled = Self::new(
                (self.width as f32 * zoom) as usize,
                (self.height as f32 * zoom) as usize,
                BLACK,
            );
            let shown = self.picture();
            // Average the part of the screen each new pixel covers, sampling it finely.
            const FINE: usize = 4;
            for y in 0..scaled.height {
                for x in 0..scaled.width {
                    let mut sum = 0.0;
                    for fine_y in 0..FINE {
                        for fine_x in 0..FINE {
                            let from_x = (x as f32 + (fine_x as f32 + 0.5) / FINE as f32) / zoom;
                            let from_y = (y as f32 + (fine_y as f32 + 0.5) / FINE as f32) / zoom;
                            let at = (from_y as usize).min(self.height - 1) * self.width
                                + (from_x as usize).min(self.width - 1);
                            sum += f32::from(shown.brightness[at]);
                        }
                    }
                    let shade = (sum / (FINE * FINE) as f32).round() as u8;
                    scaled.fill(x, y, 1, 1, [shade; 3]);
                }
            }
            scaled
        }

        pub(crate) fn picture(&self) -> Picture {
            Picture::from_bgra(&self.pixels, self.width, self.height, self.stride)
                .expect("the canvas should be a picture")
        }
    }

    pub(crate) const BLACK: [u8; 3] = [0, 0, 0];
    pub(crate) const WHITE: [u8; 3] = [255, 255, 255];
    const KEY: &str = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

    const USUAL: Drawn = Drawn::DarkOnLight;

    fn codes(screen: &Canvas, drawn: Drawn) -> Vec<String> {
        screen.picture().codes(drawn)
    }

    #[test]
    fn a_code_is_read_wherever_it_is_on_a_busy_screen_and_whatever_its_size() {
        for scale in [2, 3, 5, 8, 20] {
            let mut screen = Canvas::new(1600, 1400, [246, 246, 246]).with_writing();
            screen.draw(KEY, 300 + scale * 7, 100 + scale * 3, scale, BLACK, WHITE);
            assert_eq!(codes(&screen, USUAL), [KEY], "at {scale} pixels a square");
        }
    }

    #[test]
    fn a_code_a_page_has_scaled_is_read_through_its_soft_edges() {
        // What a browser makes of a code at each zoom and display scale: squares that are not
        // a whole number of pixels wide, from under 2.5 pixels up.
        let mut drawn = Canvas::new(420, 420, WHITE);
        drawn.draw(KEY, 30, 30, 8, BLACK, WHITE);
        for zoom in [0.31, 0.37, 0.45, 0.5, 0.62, 0.71, 0.83, 0.94, 1.1, 1.37] {
            let screen = drawn.scaled(zoom);
            assert_eq!(
                codes(&screen, USUAL),
                [KEY],
                "at {} pixels a square",
                8.0 * zoom
            );
        }
    }

    #[test]
    fn every_code_on_the_screen_is_read() {
        let mut screen = Canvas::new(1400, 700, WHITE).with_writing();
        screen.draw(KEY, 60, 80, 4, BLACK, WHITE);
        screen.draw("https://example.com/help", 800, 300, 5, BLACK, WHITE);
        let mut read = codes(&screen, USUAL);
        read.sort();
        assert_eq!(read, ["https://example.com/help", KEY]);
    }

    #[test]
    fn a_code_of_any_length_is_read() {
        // From the smallest code there is to one of over a hundred squares a side.
        for length in [1, 20, 60, 150, 400, 900] {
            let text = "otpauth://totp/".to_owned() + &"a".repeat(length);
            let mut screen = Canvas::new(700, 700, WHITE);
            screen.draw(&text, 20, 20, 5, BLACK, WHITE);
            assert_eq!(codes(&screen, USUAL), [text], "{length} more characters");
        }
    }

    #[test]
    fn a_code_in_colors_is_read_by_how_bright_they_are() {
        // Dark blue on pale yellow, on a dark page.
        let mut screen = Canvas::new(900, 700, [32, 30, 28]);
        screen.draw(KEY, 200, 120, 4, [96, 32, 16], [200, 250, 255]);
        assert_eq!(codes(&screen, USUAL), [KEY]);
        // Gray on gray, with nothing black or white anywhere.
        let mut screen = Canvas::new(900, 700, [180, 180, 180]);
        screen.draw(KEY, 200, 120, 4, [90, 90, 90], [180, 180, 180]);
        assert_eq!(codes(&screen, USUAL), [KEY]);
    }

    #[test]
    fn a_light_code_on_a_dark_page_is_read_the_other_way_round() {
        let mut screen = Canvas::new(900, 700, [24, 24, 24]);
        screen.draw(KEY, 200, 120, 4, [235, 235, 235], [24, 24, 24]);
        assert!(codes(&screen, USUAL).is_empty());
        assert_eq!(codes(&screen, Drawn::LightOnDark), [KEY]);
    }

    #[test]
    fn a_code_that_is_not_upright_is_not_looked_for() {
        // Turned a quarter: its eyes are top right, bottom right, and top left.
        let mut upright = Canvas::new(520, 520, WHITE);
        upright.draw(KEY, 40, 40, 8, BLACK, WHITE);
        let mut screen = Canvas::new(520, 520, WHITE);
        let shown = upright.picture();
        for y in 0..520 {
            for x in 0..520 {
                let shade = shown.brightness[x * 520 + (519 - y)];
                screen.fill(x, y, 1, 1, [shade; 3]);
            }
        }
        assert_eq!(codes(&upright, USUAL), [KEY]);
        assert!(codes(&screen, USUAL).is_empty());
    }

    #[test]
    fn a_screen_made_to_look_full_of_codes_is_soon_done_with() {
        // Rows and columns of corner squares, which is all a search can go by, as a page
        // could draw to keep a scan busy. More of them are found than are looked into.
        let mut screen = Canvas::new(1920, 1080, WHITE);
        let mut drawn = 0;
        for top in (20..1040).step_by(60) {
            for left in (20..1880).step_by(60) {
                for (inset, color) in [(0, BLACK), (3, WHITE), (6, BLACK)] {
                    let side = 21 - 2 * inset;
                    screen.fill(left + inset, top + inset, side, side, color);
                }
                drawn += 1;
            }
        }
        assert!(drawn > MOST_EYES * 2);
        let picture = screen.picture();
        assert_eq!(Page::of(&picture, USUAL).eyes().len(), MOST_EYES);
        let started = std::time::Instant::now();
        assert!(picture.codes(USUAL).is_empty());
        // A fraction of a second where the work is optimized; the limit only tells a search
        // that is bounded from one that is not, whatever runs the test.
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn a_screen_without_a_code_has_none() {
        let screen = Canvas::new(1200, 800, WHITE).with_writing();
        for drawn in [Drawn::DarkOnLight, Drawn::LightOnDark] {
            assert!(codes(&screen, drawn).is_empty());
        }
        // Nor does a picture too small to hold one, down to a single pixel.
        for (width, height) in [(1, 1), (1, 40), (40, 1), (20, 20)] {
            let screen = Canvas::new(width, height, BLACK);
            assert!(codes(&screen, USUAL).is_empty());
            assert!(codes(&screen, Drawn::LightOnDark).is_empty());
        }
    }

    #[test]
    fn a_code_cut_off_by_the_edge_of_the_screen_is_not_read() {
        let mut screen = Canvas::new(400, 400, WHITE);
        screen.draw(KEY, 250, 100, 4, BLACK, WHITE);
        assert!(codes(&screen, USUAL).is_empty());
        // One that only touches the edges is.
        let small = "otpauth://totp/a?secret=GEZDGNBV";
        let mut screen = Canvas::new(180, 180, WHITE);
        screen.draw(small, 0, 0, 4, BLACK, WHITE);
        let side = QrCode::new(small).unwrap().width() * 4;
        let touching = Canvas {
            width: side,
            height: side,
            stride: side * 4,
            pixels: (16..16 + side)
                .flat_map(|y| screen.pixels[y * screen.stride + 16 * 4..][..side * 4].to_vec())
                .collect(),
        };
        assert_eq!(codes(&touching, USUAL), [small]);
    }

    #[test]
    fn a_picture_is_only_made_of_pixels_that_are_there() {
        let pixels = vec![0u8; 4 * 3 * 2];
        assert!(Picture::from_bgra(&pixels, 3, 2, 12).is_some());
        // Rows may be padded, and the last row need not be.
        assert!(Picture::from_bgra(&[0u8; 16 + 12], 3, 2, 16).is_some());
        assert_eq!(Picture::bytes_of(3, 2, 16), Some(28));
        // Empty, a stride narrower than a row, too few bytes, or a size that overflows.
        assert!(Picture::from_bgra(&pixels, 0, 2, 12).is_none());
        assert!(Picture::from_bgra(&pixels, 3, 0, 12).is_none());
        assert!(Picture::from_bgra(&pixels, 3, 2, 11).is_none());
        assert!(Picture::from_bgra(&pixels, 3, 3, 12).is_none());
        assert!(Picture::from_bgra(&pixels, usize::MAX / 2, 2, usize::MAX).is_none());
        assert!(Picture::from_bgra(&pixels, 3, usize::MAX, 12).is_none());
        assert_eq!(Picture::bytes_of(0, 2, 12), None);
        assert_eq!(Picture::bytes_of(3, 2, 11), None);
        assert_eq!(Picture::bytes_of(usize::MAX / 2, 2, usize::MAX), None);
    }

    #[test]
    fn brightness_is_weighed_as_the_eye_sees_it() {
        // Blue, green, red, white, and black pixels.
        let pixels = [
            [255, 0, 0, 255],
            [0, 255, 0, 255],
            [0, 0, 255, 255],
            [255, 255, 255, 0],
            [0, 0, 0, 255],
        ]
        .concat();
        let picture = Picture::from_bgra(&pixels, 5, 1, 20).unwrap();
        assert_eq!(picture.brightness, [28, 149, 76, 255, 0]);
    }
}
