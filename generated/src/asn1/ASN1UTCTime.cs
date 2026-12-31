namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Properties = Org.BouncyCastle.Utilities.Properties;

/// <summary>
/// - * UTC time object.
/// Internal facade of <see cref="Asn1UtcTime"/>.
/// </summary>
/// <remarks>
/// <para>
/// This datatype is valid only from 1950-01-01 00:00:00 UTC until 2049-12-31 23:59:59 UTC.
/// </para>
///
/// <para>X.690</para>
/// <para>11: Restrictions on BER employed by both CER and DER</para>
/// <para>11.8 UTCTime </para>
/// 11.8.1 The encoding shall terminate with "Z",
/// as described in the ITU-T X.680 | ISO/IEC 8824-1 clause on UTCTime.
/// <para>
/// 11.8.2 The seconds element shall always be present.
/// </para><para>
/// 11.8.3 Midnight (GMT) shall be represented in the form:
///
/// "YYMMDD000000Z"
///
/// where "YYMMDD" represents the day following the midnight in question.</para>
/// </remarks>
public partial class Asn1UtcTime : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1UtcTime.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1UtcTime), IBerTags.UtcTime);

	/// <summary>Return an UTC Time from the passed in object.</summary>
	/// <param name="obj">an ASN1UTCTime or an object that can be converted into one.</param>
	/// <returns>an ASN1UTCTime instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1UtcTime GetInstance(object obj) {
		if (obj == null || obj is Asn1UtcTime) {
			return (Asn1UtcTime)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1UtcTime) {
				return (Asn1UtcTime)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1UtcTime)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return an UTC Time from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                     otherwise.
	/// </param>
	/// <returns>an ASN1UTCTime instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1UtcTime GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1UtcTime)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1UtcTime GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1UtcTime)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/// <summary>
	/// The correct format for this is YYMMDDHHMMSSZ (it used to be that seconds were
	/// never encoded. When you're creating one of these objects from scratch, that's
	/// what you want to use, otherwise we'll try to deal with whatever gets read from
	/// the input stream... (this is why the input format is different from the getTime()
	/// method output).
	/// </summary>
	/// <param name="time">the time string.</param>
	public Asn1UtcTime(string time) {
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(time);
		try {
			FromString(time, out _);
		}
		catch (System.FormatException e) {
			throw new System.ArgumentException("invalid UTCTime format", "time", e);
		}
	}

	/// <summary>Base constructor from a java.util.date object</summary>
	/// <param name="time">the Date to build the time from.</param>
	public Asn1UtcTime(System.DateTime time) {
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
		SimpleDateFormat dateF = new SimpleDateFormat("yyMMddHHmmss'Z'", LocaleUtil.EN_Locale);
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(dateF.Format(time_));
	}

	/// <summary>
	/// Base constructor from a <c>Date</c> and an explicit <c>Locale</c>. The <c>locale</c>
	/// selects the calendar used by the underlying <c>SimpleDateFormat</c>. Most callers
	/// should prefer the simple <see cref="Asn1UtcTime"/> form, which always formats under an
	/// English Gregorian locale (so the encoded year is the spec-mandated Gregorian one
	/// regardless of <c>Locale.getDefault()</c>, including on JVMs whose default uses a
	/// non-Gregorian calendar such as Thai Buddhist <c>th_TH_TH_#u-nu-thai</c> or Japanese
	/// Imperial <c>ja_JP_JP_#u-ca-japanese</c>). Reach for this <c>(Date, Locale)</c> form
	/// only when you need explicit control over the formatter's calendar.
	/// </summary>
	/// <param name="time">a date object representing the time of interest.</param>
	/// <param name="locale">the Locale whose calendar the underlying SimpleDateFormat should use.</param>
	public Asn1UtcTime(Date time, Locale locale) {
		SimpleDateFormat dateF = new SimpleDateFormat("yyMMddHHmmss'Z'", locale);
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(dateF.Format(time));
	}

	internal Asn1UtcTime(byte[] contents) {
		if (contents.Length < 2) {
			throw new System.ArgumentException("UTCTime string too short");
		}
		this.contents = contents;
		if (!(IsDigit(0) && IsDigit(1))) {
			throw new System.ArgumentException("illegal characters in UTCTime string");
		}
	}

	/// <summary>
	/// Return the time as a date based on whatever a 2 digit year will return. For
	/// standardised processing use getAdjustedDate().
	/// </summary>
	/// <returns>the resulting date</returns>
	/// <remarks>Throws <c>ParseException</c> if the date string cannot be parsed.</remarks>
	public virtual Date GetDate() {
		SimpleDateFormat dateF = new SimpleDateFormat("yyMMddHHmmssz", LocaleUtil.EN_Locale);
		return dateF.Parse(TimeString);
	}

	/// <summary>
	/// Return the time as an adjusted date
	/// in the range of 1950 - 2049.
	/// </summary>
	/// <value>a date in the range of 1950 to 2049.</value>
	/// <remarks>Throws <c>ParseException</c> if the date string cannot be parsed.</remarks>
	public virtual Date AdjustedDate {
		get {
			SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMddHHmmssz", LocaleUtil.EN_Locale);
			dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
			return dateF.Parse(AdjustedTime);
		}
	}

	/// <summary>
	/// Return the time - always in the form of
	///  YYMMDDhhmmssGMT(+hh:mm|-hh:mm).
	/// </summary>
	/// <remarks>
	/// <para>
	/// Normally in a certificate we would expect "Z" rather than "GMT",
	/// however adding the "GMT" means we can just use:
	/// <code>
	///     dateF = new SimpleDateFormat("yyMMddHHmmssz");
	/// </code>
	/// To read in the time and get a date which is compatible with our local
	/// time zone.
	/// </para><para>
	/// Note: In some cases, due to the local date processing, this
	/// may lead to unexpected results. If you want to stick the normal
	/// convention of 1950 to 2049 use the getAdjustedTime() method.</para>
	/// </remarks>
	public virtual string TimeString {
		get {
			string stime = global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
			//
			// standardise the format.
			//
			if (stime.IndexOfOrdinal('-') < 0 && stime.IndexOfOrdinal('+') < 0) {
				if (stime.Length == 11) {
					return stime.SubstringTo(0, 10) + "00GMT+00:00";
				}
				else {
					return stime.SubstringTo(0, 12) + "GMT+00:00";
				}
			}
			else {
				int index = stime.IndexOfOrdinal('-');
				if (index < 0) {
					index = stime.IndexOfOrdinal('+');
				}
				string d = stime;
				if (index == stime.Length - 3) {
					d += "00";
				}
				if (index == 10) {
					return d.SubstringTo(0, 10) + "00GMT" + d.SubstringTo(10, 13) + ":" + d.SubstringTo(13, 15);
				}
				else {
					return d.SubstringTo(0, 12) + "GMT" + d.SubstringTo(12, 15) + ":" + d.SubstringTo(15, 17);
				}
			}
		}
	}

	/// <summary>
	/// Return a time string as an adjusted date with a 4 digit year. This goes
	/// in the range of 1950 - 2049.
	/// </summary>
	public virtual string AdjustedTime {
		get {
			string d = this.TimeString;
			if (d[0] < '5') {
				return "20" + d;
			}
			else {
				return "19" + d;
			}
		}
	}

	private bool IsDigit(int pos) {
		return contents.Length > pos && (sbyte)contents[pos] >= '0' && (sbyte)contents[pos] <= '9';
	}

	internal sealed override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, contents.Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.UtcTime, contents);
	}

	public override bool Asn1Equals(Asn1Object o) {
		if (!(o is Asn1UtcTime)) {
			return false;
		}
		return Arrays.AreEqual(contents, ((Asn1UtcTime)o).contents);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	public override string ToString() {
		return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
	}

	internal static Asn1UtcTime CreatePrimitive(byte[] contents) {
		// Parse path (ASN1InputStream / getInstance(byte[]) / implicit-tag decode): reject
		// structurally malformed content - non-digit or out-of-range fields, illegal lengths,
		// missing/garbage terminators - that the lenient constructor would otherwise accept and
		// that getDate() would turn into a nonsensical Date or fail on. Programmatic construction
		// (String/Date constructors) and DER re-encoding (toDERObject) do not pass through here.
		// The message deliberately omits the raw content (it may carry control characters).
		// Setting Properties.ASN1_ALLOW_ZONELESS_UTCTIME widens this by exactly one value - the
		// zone-less "YYMMDDHHMMSS", which is not legal UTCTime but which getTime() has always read
		// as GMT and which turns up in CMS signing-time attributes in circulation (github #2411).
		// Nothing else is admitted by it, and the property has to be set for even that much. Both
		// extra tests are on the failure path, so well-formed values cost nothing.
		if (!Asn1TimeFormat.IsValidUTCTime(contents) && !(Asn1TimeFormat.IsZoneLessUTCTime(contents) && Properties.IsOverrideSet(Properties.Asn1AllowZonelessUtctime))) {
			throw new System.ArgumentException("invalid UTCTime format");
		}
		return new Asn1UtcTime(contents);
	}

	internal override Asn1Object ToDERObject() {
		// BC stays lenient on read - non-DER UTCTime (e.g. missing seconds, '+hhmm' offset
		// in place of 'Z') is parsed without complaint. When emitting DER, however, the
		// primitive's contents must conform to X.690 sec. 11.8 / RFC 5280 sec. 4.1.2.5.1.
		// Setting Properties.ASN1_ALLOW_NON_DER_TIME to "false" enforces that on write to a
		// DEROutputStream (default "true"/unset preserves the historical pass-through).
		if (!Properties.IsOverrideSet(Properties.Asn1AllowNonDerTime, true) && !IsDERUTCTime(contents)) {
			throw new DerEncodingException("cannot emit UTCTime as DER: not in DER format (see Properties.ASN1_ALLOW_NON_DER_TIME)");
		}
		return this;
	}

	/// <summary>
	/// DER UTCTime (X.690 sec. 11.8): the seconds element is always present and the value is
	/// terminated by "Z", i.e. exactly "YYMMDDHHMMSSZ".
	/// </summary>
	private static bool IsDERUTCTime(byte[] contents) {
		if (contents.Length != 13 || contents[12] != 'Z') {
			return false;
		}
		for (int i = 0; i != 12; i++) {
			if ((sbyte)contents[i] < '0' || (sbyte)contents[i] > '9') {
				return false;
			}
		}
		return true;
	}
}
