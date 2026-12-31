namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Properties = Org.BouncyCastle.Utilities.Properties;

/// <summary>
/// Strict well-formedness checks for the character content of ASN.1
/// <see cref="Asn1UtcTime"/> (<c>UTCTime</c>) and <see cref="Asn1GeneralizedTime"/>
/// (<c>GeneralizedTime</c>) values.
/// </summary>
/// <remarks>
/// <para>
/// BC parses time values leniently (see <c>ASN1UTCTime(byte[])</c> /
/// <c>ASN1GeneralizedTime(byte[])</c>, which only check that the leading
/// year digits are present): any byte sequence whose first two/four bytes are
/// digits is accepted, so control characters, out-of-range fields and stray
/// trailing bytes survive into a parsed object, and <c>getDate()</c> then
/// either yields a nonsensical <c>java.util.Date</c> (via the lenient
/// <c>SimpleDateFormat</c>/<c>Calendar</c> rollover) or throws.
/// </para><para>
/// These helpers validate the structure of the content against the legal
/// forms of X.680 sec. 46 (GeneralizedTime) / sec. 47 (UTCTime) — i.e. the full
/// set of encodings BC reads, not just the DER-restricted form checked by
/// <c>ASN1UTCTime.isDERUTCTime</c>. A value rejected here could never denote a
/// real instant; a value accepted here is well-formed but is not guaranteed to
/// be DER (use the <c>Properties.ASN1_ALLOW_NON_DER_TIME</c> write-side gate for
/// that). The day is checked against the length of the month it names, February
/// included, so the 30th of February is refused rather than read back as the 2nd
/// of March; setting <c>Properties.ASN1_ALLOW_NON_DER_TIME</c> admits such a day
/// for a caller that has to read what the JDK's own CertificateFactory accepts.
/// </para><para>
/// Field ranges enforced: month 01-12, day 01 to the length of the month, hour 00-23, minute 00-59,
/// second 00-59 (ASN.1 time does not represent leap seconds), and, for a numeric
/// zone offset, offset-hours 00-23 and offset-minutes 00-59 (a loose structural
/// bound, not a UTC-offset policy). The year is range-unrestricted.
/// </para><para>
/// This class is a JCA-free, lightweight helper; it performs no parsing or
/// allocation and does not change any existing parse behaviour.</para>
/// </remarks>
internal partial class Asn1TimeFormat {
	private Asn1TimeFormat() {
	}

	/// <summary>Validate the content bytes of a <c>UTCTime</c>.</summary>
	/// <param name="contents">the raw content octets (ASCII), as held by <see cref="Asn1UtcTime"/>.</param>
	/// <returns>true iff <c>contents</c> is a structurally valid UTCTime value.</returns>
	/// <remarks>
	/// Legal forms (X.680 sec. 47.3): <c>YYMMDDHHMMZ</c>,
	/// <c>YYMMDDHHMMSSZ</c>, <c>YYMMDDHHMM(+|-)HHMM</c>,
	/// <c>YYMMDDHHMMSS(+|-)HHMM</c>. A zone (either <c>Z</c> or a numeric
	/// offset) is mandatory - item c) of the clause - unlike GeneralizedTime,
	/// where a zone-less local time is legal. The one zone-less UTCTime BC will
	/// decode, and only on request, is covered by <c>isZoneLessUTCTime(byte[])</c>.
	/// </remarks>
	internal static bool IsValidUTCTime(byte[] contents) {
		int len = contents.Length;
		if (len != 11 && len != 13 && len != 15 && len != 17) {
			return false;
		}
		// YYMMDDHHMM is always the first ten characters (month at offset 2), and
		// for UTCTime the minute at offset 8 is always present.
		if (!IsDigits(contents, 0, 10) || !ValidMonthDayHour(contents, 2) || TwoDigit(contents, 8) > 59) {
			return false;
		}
		switch (len) {
		case 11:
			return contents[10] == 'Z';
		case 13:
			return ValidSeconds(contents, 10) && contents[12] == 'Z';
		case 15:
			return IsZoneOffsetHHMM(contents, 10);
		case 17:
			return ValidSeconds(contents, 10) && IsZoneOffsetHHMM(contents, 12);
		default:
			return false;
		}
	}

	/// <summary>Is this the zone-less <c>YYMMDDHHMMSS</c> UTCTime?</summary>
	/// <param name="contents">the raw content octets (ASCII), as held by <see cref="Asn1UtcTime"/>.</param>
	/// <returns>true iff <c>contents</c> is a well-formed zone-less UTCTime.</returns>
	/// <remarks>
	/// <para>
	/// The value is not a legal UTCTime - X.680 sec. 47.3 makes the zone
	/// mandatory - so <c>isValidUTCTime(byte[])</c> rejects it and BC does not
	/// decode it by default. It is singled out here because it is the one
	/// zone-less form BC can make sense of and the one found in the field, in CMS
	/// signing-time attributes among others (github #2411):
	/// <see cref="Asn1UtcTime.TimeString"/> carries an explicit branch that reads a
	/// zone-less value as GMT, so twelve digits denote a real instant and
	/// re-encode unchanged. Setting <c>Properties.ASN1_ALLOW_ZONELESS_UTCTIME</c>
	/// admits exactly this form, and nothing else.
	/// </para><para>
	/// The zone-less <c>YYMMDDHHMM</c> (no seconds) is deliberately not included:
	/// <c>getTime()</c>'s branch indexes twelve characters unconditionally, so a
	/// ten-character value has never yielded a date, only a
	/// <c>StringIndexOutOfBoundsException</c>.</para>
	/// </remarks>
	internal static bool IsZoneLessUTCTime(byte[] contents) {
		return contents.Length == 12 && IsDigits(contents, 0, 10) && ValidMonthDayHour(contents, 2) && TwoDigit(contents, 8) <= 59 && ValidSeconds(contents, 10);
	}

	/// <summary>Validate the content bytes of a <c>GeneralizedTime</c>.</summary>
	/// <param name="contents">the raw content octets (ASCII), as held by <see cref="Asn1GeneralizedTime"/>.</param>
	/// <returns>true iff <c>contents</c> is a structurally valid GeneralizedTime value.</returns>
	/// <remarks>
	/// Legal forms (X.680 sec. 46): <c>YYYYMMDDHH</c> followed by an optional
	/// <c>MM</c> and optional <c>SS</c>, an optional fractional part
	/// (<c>.</c> or <c>,</c> then one or more digits), and an optional zone
	/// (nothing for local time, <c>Z</c>, or a numeric <c>(+|-)HHMM</c> offset).
	/// </remarks>
	internal static bool IsValidGeneralizedTime(byte[] contents) {
		int len = contents.Length;
		// Minimum is YYYYMMDDHH.
		if (len < 10) {
			return false;
		}
		// YYYYMMDDHH is the first ten characters (month at offset 4); minute and
		// second are optional and validated by the scan below.
		if (!IsDigits(contents, 0, 10) || !ValidMonthDayHour(contents, 4)) {
			return false;
		}
		int idx = 10;
		// Optional minutes, and (only if minutes present) optional seconds.
		if (TwoDigitsAt(contents, idx)) {
			if (TwoDigit(contents, idx) > 59) {
				return false;
			}
			idx += 2;
			if (TwoDigitsAt(contents, idx)) {
				if (TwoDigit(contents, idx) > 59) {
					return false;
				}
				idx += 2;
			}
		}
		// Optional fractional part on the least significant element present.
		if (idx < len && (contents[idx] == '.' || contents[idx] == ',')) {
			int frac = idx + 1;
			idx = frac;
			while (idx < len && IsDigit(contents[idx])) {
				idx++;
			}
			if (idx == frac) {
				return false;
				// the decimal mark must be followed by at least one digit
			}
		}
		// Optional zone: end-of-string (local time), 'Z', or a numeric offset.
		if (idx == len) {
			return true;
		}
		if (contents[idx] == 'Z') {
			return idx + 1 == len;
		}
		return IsZoneOffsetHHMM(contents, idx) || IsZoneOffsetHH(contents, idx);
	}

	/// <summary>
	/// Validate the mandatory month/day/hour fields. <c>monthOff</c> is the
	/// absolute offset of the first month digit: 2 for UTCTime (two-digit year),
	/// 4 for GeneralizedTime (four-digit year). The minute field is mandatory for
	/// UTCTime but optional for GeneralizedTime, so it is checked by the callers
	/// rather than here.
	/// </summary>
	private static bool ValidMonthDayHour(byte[] c, int monthOff) {
		int month = TwoDigit(c, monthOff);
		int day = TwoDigit(c, monthOff + 2);
		int hour = TwoDigit(c, monthOff + 4);
		if (month < 1 || month > 12 || day < 1 || hour > 23) {
			return false;
		}
		if (day > DaysInMonth(month, YearAt(c, monthOff))) {
			// the property admits the day the lenient calendar behind getDate() would roll away
			return Properties.IsOverrideSet(Properties.Asn1AllowNonDerTime);
		}
		return true;
	}

	/// <summary>
	/// The year this value names, a UTCTime's two digits read through the RFC 5280 sec. 4.1.2.5.1
	/// window (50-99 are 19xx, 00-49 are 20xx) as ASN1UTCTime reads them.
	/// </summary>
	private static int YearAt(byte[] c, int monthOff) {
		if (monthOff == 2) {
			int year = TwoDigit(c, 0);
			return (year >= 50) ? 1900 + year : 2000 + year;
		}
		return TwoDigit(c, 0) * 100 + TwoDigit(c, 2);
	}

	/// <summary>
	/// Length of the month, February taking the Gregorian leap rule proleptically as ISO 8601 does,
	/// so the 29th of February 1500 - a Julian date GregorianCalendar still accepts - is not a day.
	/// </summary>
	private static int DaysInMonth(int month, int year) {
		switch (month) {
		case 2:
			return IsLeapYear(year) ? 29 : 28;
		case 4:
		case 6:
		case 9:
		case 11:
			return 30;
		default:
			return 31;
		}
	}

	private static bool IsLeapYear(int year) {
		return (year % 4) == 0 && ((year % 100) != 0 || (year % 400) == 0);
	}

	private static bool ValidSeconds(byte[] c, int off) {
		return TwoDigitsAt(c, off) && TwoDigit(c, off) <= 59;
	}

	/// <summary>
	/// A <c>Z</c>-less numeric zone offset <c>(+|-)HH</c> occupying exactly the remainder of the content.
	/// </summary>
	private static bool IsZoneOffsetHH(byte[] c, int off) {
		if (off + 3 == c.Length) {
			if (c[off] != '+' && c[off] != '-') {
				return false;
			}
			if (!TwoDigitsAt(c, off + 1)) {
				return false;
			}
			return TwoDigit(c, off + 1) <= 14;
		}
		return false;
	}

	/// <summary>
	/// A <c>Z</c>-less numeric zone offset <c>{@code (+|-)HHMM} occupying exactly the remainder of the content.</c>
	/// </summary>
	private static bool IsZoneOffsetHHMM(byte[] c, int off) {
		if (off + 5 == c.Length) {
			if (c[off] != '+' && c[off] != '-') {
				return false;
			}
			if (!IsDigits(c, off + 1, 4)) {
				return false;
			}
			return TwoDigit(c, off + 1) <= 14 && TwoDigit(c, off + 3) <= 59;
		}
		return false;
	}

	private static bool TwoDigitsAt(byte[] c, int off) {
		return off + 2 <= c.Length && IsDigit(c[off]) && IsDigit(c[off + 1]);
	}

	private static bool IsDigits(byte[] c, int off, int count) {
		if (off + count > c.Length) {
			return false;
		}
		for (int i = 0; i < count; i++) {
			if (!IsDigit(c[off + i])) {
				return false;
			}
		}
		return true;
	}

	private static bool IsDigit(byte b) {
		return (sbyte)b >= '0' && (sbyte)b <= '9';
	}

	private static int TwoDigit(byte[] c, int off) {
		// Callers guarantee c[off] and c[off+1] are ASCII digits.
		return ((sbyte)c[off] - '0') * 10 + ((sbyte)c[off + 1] - '0');
	}
}
