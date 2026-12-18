//! Time-based one-time passwords (RFC 6238) in the formats Bitwarden stores.
//!
//! An item's TOTP field can hold a bare Base32 secret, an `otpauth://totp/...` URI specifying
//! the algorithm, digit count, and period, or a `steam://SECRET` URI for Steam Guard codes.
//!
//! A website usually hands the key over as a QR code of such an `otpauth://` URI, which [`scan`]
//! reads from a picture of the part of the screen that shows it.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::qr::{Drawn, Picture};

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

struct Params {
    secret: Vec<u8>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    steam: bool,
}

/// Returns how many seconds remain before the code at `unix_time` expires (inclusive).
pub(crate) fn seconds_left(config: &str, unix_time: u64) -> Result<u64> {
    let period = period(config)?;
    Ok(period - unix_time % period)
}

/// Returns the TOTP time step (period) in seconds.
pub(crate) fn period(config: &str) -> Result<u64> {
    Ok(parse(config)?.period)
}

/// Computes the TOTP code for `config` at `unix_time` (seconds since Unix epoch).
pub(crate) fn code(config: &str, unix_time: u64) -> Result<String> {
    let params = parse(config)?;
    let counter = (unix_time / params.period).to_be_bytes();

    macro_rules! mac {
        ($hash:ty) => {{
            let mut mac = Hmac::<$hash>::new_from_slice(&params.secret)
                .map_err(|_| invalid("secret is not a valid HMAC key"))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    let digest = match params.algorithm {
        Algorithm::Sha1 => mac!(Sha1),
        Algorithm::Sha256 => mac!(Sha256),
        Algorithm::Sha512 => mac!(Sha512),
    };

    // Dynamic truncation: the low nibble of the last byte picks four bytes of the digest.
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let mut binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);

    if params.steam {
        let mut code = String::with_capacity(5);
        for _ in 0..5 {
            code.push(char::from(
                STEAM_ALPHABET[binary as usize % STEAM_ALPHABET.len()],
            ));
            binary /= STEAM_ALPHABET.len() as u32;
        }
        return Ok(code);
    }

    let modulus = 10u64.pow(params.digits);
    Ok(format!(
        "{:0width$}",
        u64::from(binary) % modulus,
        width = params.digits as usize
    ))
}

/// Reads the authenticator key from the QR code in `picture`, which shows the area of the screen
/// the user selected. With no picture, as when the area could not be captured, there is no code
/// to read.
///
/// The key is the code's whole `otpauth://` URI, which is what Bitwarden's own clients keep when
/// they scan one: it carries the algorithm, digit count, and period the website chose along with
/// the secret. A code that says anything else is passed over, as the area may take in others.
///
/// # Errors
///
/// [`Error::InvalidInput`] if no code in the area holds a key, if the only `otpauth://` code
/// there is holds one that cannot be used (a counter-based `otpauth://hotp/` one, for example),
/// or if several codes hold different keys, since nothing says which one is meant.
pub(crate) fn scan(picture: Option<&Picture>) -> Result<String> {
    // Nearly every code is dark on light, so the other way round is looked for only if that
    // turns up no key.
    let mut texts = Vec::new();
    for drawn in [Drawn::DarkOnLight, Drawn::LightOnDark] {
        if let Some(picture) = picture {
            texts.extend(picture.codes(drawn));
        }
        if texts
            .iter()
            .any(|text| key_in(text).is_some_and(|key| key.is_ok()))
        {
            break;
        }
    }
    let key = scanned(&texts);
    // Every text read may be a key, chosen or not.
    texts.zeroize();
    key
}

/// Returns the authenticator key that the text of a QR code is, an error if it is an
/// `otpauth://` URI that cannot be used as one, or `None` if it is something else.
fn key_in(text: &str) -> Option<Result<&str>> {
    let text = text.trim();
    strip_prefix_ignore_case(text, "otpauth://")?;
    Some(parse(text).map(|_| text))
}

/// Picks the authenticator key out of the texts of the QR codes in the selected area.
fn scanned(texts: &[String]) -> Result<String> {
    let mut keys: Vec<&str> = Vec::new();
    let mut unusable = None;
    for text in texts {
        match key_in(text) {
            Some(Ok(key)) if !keys.contains(&key) => keys.push(key),
            Some(Err(error)) => unusable = unusable.or(Some(error)),
            _ => {}
        }
    }
    match keys.as_slice() {
        [key] => Ok((*key).to_owned()),
        [] => Err(unusable.unwrap_or_else(|| {
            Error::InvalidInput(
                if texts.is_empty() {
                    "no QR code was found in the selected area; the whole code must be inside it"
                } else {
                    "no QR code in the selected area holds an authenticator key"
                }
                .into(),
            )
        })),
        _ => Err(Error::InvalidInput(
            "more than one QR code in the selected area holds an authenticator key".into(),
        )),
    }
}

fn parse(config: &str) -> Result<Params> {
    let config = config.trim();
    let mut params = Params {
        secret: Vec::new(),
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
        steam: false,
    };

    if let Some(secret) = strip_prefix_ignore_case(config, "steam://") {
        params.secret = decode_secret(secret)?;
        params.steam = true;
        return Ok(params);
    }

    if strip_prefix_ignore_case(config, "otpauth://").is_none() {
        params.secret = decode_secret(config)?;
        return Ok(params);
    }

    let url = reqwest::Url::parse(config).map_err(|_| invalid("malformed otpauth URI"))?;
    if !url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("totp"))
    {
        return Err(invalid("only time-based (TOTP) otpauth URIs are supported"));
    }
    let mut secret = None;
    for (key, value) in url.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_secret(&value)?),
            "algorithm" => {
                params.algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => return Err(invalid("algorithm must be SHA1, SHA256, or SHA512")),
                }
            }
            "digits" => {
                params.digits = value
                    .parse()
                    .ok()
                    .filter(|digits| (1..=10).contains(digits))
                    .ok_or_else(|| invalid("digit count is out of range"))?;
            }
            "period" => {
                params.period = value
                    .parse()
                    .ok()
                    .filter(|period| *period > 0)
                    .ok_or_else(|| invalid("period must be a positive number"))?;
            }
            _ => {}
        }
    }
    params.secret = secret.ok_or_else(|| invalid("otpauth URI is missing a secret"))?;
    Ok(params)
}

/// Decodes a Base32 secret leniently (any case, optional padding, ignoring spaces and hyphens).
fn decode_secret(secret: &str) -> Result<Vec<u8>> {
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| invalid("secret is not valid Base32"))?;
    if decoded.is_empty() {
        return Err(invalid("secret is empty"));
    }
    Ok(decoded)
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

fn invalid(reason: &str) -> Error {
    Error::InvalidInput(format!("invalid authenticator key: {reason}"))
}

/// Formats a verification code for display by inserting a space between its two halves when it
/// has an even length greater than 4 (e.g., `123456` -> `123 456`). Do not use for copying or
/// typing.
pub fn grouped(code: &str) -> String {
    let length = code.chars().count();
    if length <= 4 || !length.is_multiple_of(2) {
        return code.to_owned();
    }
    let half = code
        .char_indices()
        .nth(length / 2)
        .map_or(code.len(), |(at, _)| at);
    format!("{} {}", &code[..half], &code[half..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qr::tests::{BLACK, Canvas, WHITE};

    /// What an error says, which for a rejected scan is what the user is shown.
    fn why(result: Result<String>) -> String {
        result.expect_err("the scan should be rejected").to_string()
    }

    #[test]
    fn the_key_is_read_from_the_code_that_holds_one_and_kept_whole() {
        let key = format!(
            "otpauth://totp/Example:alice@example.com?secret={SHA256_SECRET}&issuer=Example&algorithm=SHA256&digits=8&period=60"
        );
        // An area drawn generously: it takes in the key and another code beside it.
        let mut screen = Canvas::new(1500, 700, WHITE).with_writing();
        screen.draw("https://example.com/help", 40, 60, 4, BLACK, WHITE);
        screen.draw(&key, 800, 40, 4, BLACK, WHITE);
        let scanned = scan(Some(&screen.picture())).unwrap();
        assert_eq!(scanned, key);
        // What was scanned makes the codes the website expects: the RFC's SHA-256 code for its
        // second time step, which at 60 seconds a step is the second minute.
        assert_eq!(code(&scanned, 119).unwrap(), "46119246");
        assert_eq!(period(&scanned).unwrap(), 60);

        // The same key shown twice is still one key.
        screen.draw(&key, 40, 300, 3, BLACK, WHITE);
        assert_eq!(scan(Some(&screen.picture())).unwrap(), key);
    }

    #[test]
    fn a_key_is_found_however_its_code_is_drawn() {
        let key = format!("otpauth://totp/Example?secret={SHA1_SECRET}");
        // Light on dark, as a page in dark mode may draw it.
        let mut screen = Canvas::new(700, 600, [20, 20, 20]);
        screen.draw(&key, 100, 60, 5, [240, 240, 240], [20, 20, 20]);
        assert_eq!(scan(Some(&screen.picture())).unwrap(), key);
    }

    #[test]
    fn an_area_without_a_key_says_what_is_missing() {
        // An area that could not be captured, and one that shows no code.
        assert!(why(scan(None)).contains("no QR code was found in the selected area"));
        let mut screen = Canvas::new(900, 600, WHITE).with_writing();
        assert!(why(scan(Some(&screen.picture()))).contains("no QR code was found"));

        // A code that is something else, such as the address of a help page.
        screen.draw("https://example.com/help", 40, 60, 4, BLACK, WHITE);
        assert!(why(scan(Some(&screen.picture()))).contains("holds an authenticator key"));
        // So is anything that only looks like a secret: a key is told by its `otpauth://` URI.
        assert!(why(scanned(&[SHA1_SECRET.to_owned()])).contains("holds an authenticator key"));

        // A counter-based key, which cannot make the codes this field is for.
        let counted = format!("otpauth://hotp/Example?secret={SHA1_SECRET}&counter=0");
        assert!(why(scanned(std::slice::from_ref(&counted))).contains("only time-based"));
        // It does not stand in the way of a key that can be used.
        let key = format!("OTPAUTH://totp/Example?secret={SHA1_SECRET}");
        assert_eq!(scanned(&[counted, format!("  {key}\n")]).unwrap(), key);
    }

    #[test]
    fn two_different_keys_in_the_area_are_not_chosen_between() {
        let one = format!("otpauth://totp/One?secret={SHA1_SECRET}");
        let other = format!("otpauth://totp/Other?secret={SHA256_SECRET}");
        let mut screen = Canvas::new(1300, 600, WHITE);
        screen.draw(&one, 40, 60, 4, BLACK, WHITE);
        screen.draw(&other, 700, 60, 4, BLACK, WHITE);
        assert!(why(scan(Some(&screen.picture()))).contains("more than one QR code"));
    }

    #[test]
    fn a_code_is_shown_in_two_halves_where_it_has_them() {
        assert_eq!(grouped("123456"), "123 456");
        assert_eq!(grouped("12345678"), "1234 5678");
        // Too short or odd-length codes are returned unchanged.
        assert_eq!(grouped("1234"), "1234");
        assert_eq!(grouped("1234567"), "1234567");
        assert_eq!(grouped(""), "");
    }

    // The secrets from RFC 6238 appendix B, base32-encoded.
    const SHA1_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SHA256_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const SHA512_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

    fn uri(secret: &str, algorithm: &str) -> String {
        format!("otpauth://totp/Example:alice?secret={secret}&algorithm={algorithm}&digits=8")
    }

    #[test]
    fn matches_the_rfc_6238_vectors() {
        let vectors: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for &(time, sha1, sha256, sha512) in vectors {
            assert_eq!(code(&uri(SHA1_SECRET, "SHA1"), time).unwrap(), sha1);
            assert_eq!(code(&uri(SHA256_SECRET, "SHA256"), time).unwrap(), sha256);
            assert_eq!(code(&uri(SHA512_SECRET, "SHA512"), time).unwrap(), sha512);
        }
    }

    #[test]
    fn a_bare_secret_means_six_digits_sha1_and_thirty_seconds() {
        // The RFC's 8-digit SHA-1 code at T=59 is 94287082; six digits keeps the low six.
        assert_eq!(code(SHA1_SECRET, 59).unwrap(), "287082");
        // Lowercase, spaces, hyphens, and padding are all accepted.
        assert_eq!(
            code("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==", 59).unwrap(),
            "287082"
        );
        // The code is stable within a period and changes at its boundary.
        assert_eq!(
            code(SHA1_SECRET, 30).unwrap(),
            code(SHA1_SECRET, 59).unwrap()
        );
        assert_ne!(
            code(SHA1_SECRET, 59).unwrap(),
            code(SHA1_SECRET, 60).unwrap()
        );
    }

    #[test]
    fn the_period_and_digits_can_be_set() {
        let config = format!("otpauth://totp/x?secret={SHA1_SECRET}&period=60&digits=7");
        // With a 60-second period, T=59 is still counter 0 and T=60 is counter 1.
        assert_eq!(code(&config, 0).unwrap(), code(&config, 59).unwrap());
        assert_ne!(code(&config, 59).unwrap(), code(&config, 60).unwrap());
        assert_eq!(code(&config, 0).unwrap().len(), 7);
    }

    #[test]
    fn a_code_counts_down_to_the_end_of_its_period() {
        assert_eq!(seconds_left(SHA1_SECRET, 0).unwrap(), 30);
        assert_eq!(seconds_left(SHA1_SECRET, 29).unwrap(), 1);
        assert_eq!(seconds_left(SHA1_SECRET, 30).unwrap(), 30);
        let slow = format!("otpauth://totp/x?secret={SHA1_SECRET}&period=60");
        assert_eq!(seconds_left(&slow, 45).unwrap(), 15);
    }

    #[test]
    fn steam_codes_use_the_steam_alphabet() {
        let steam = code(&format!("steam://{SHA1_SECRET}"), 59).unwrap();
        assert_eq!(steam.len(), 5);
        assert!(steam.bytes().all(|byte| STEAM_ALPHABET.contains(&byte)));
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        for config in [
            "",
            "not base32!",
            "otpauth://hotp/x?secret=GEZDGNBV",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=GEZDGNBV&digits=0",
            "otpauth://totp/x?secret=GEZDGNBV&period=0",
            "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5",
        ] {
            assert!(code(config, 59).is_err(), "{config:?} should be rejected");
        }
    }
}
