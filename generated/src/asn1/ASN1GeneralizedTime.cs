namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Properties = Org.BouncyCastle.Utilities.Properties;

/// <summary>Base class representing the ASN.1 GeneralizedTime type.</summary>
/// <remarks>
/// <para>
/// The main difference between these and UTC time is a 4 digit year.
/// </para>
/// <para>
/// One second resolution date+time on UTC timezone (Z)
/// with 4 digit year (valid from 0001 to 9999).
/// </para><para>
/// Timestamp format is:  yyyymmddHHMMSS'Z'
/// </para><para>
/// X.690
/// This is what is called "restricted string",
/// and it uses ASCII characters to encode digits and supplemental data.
///
/// 11: Restrictions on BER employed by both CER and DER
/// 11.7 GeneralizedTime
/// </para><para>
/// 11.7.1 The encoding shall terminate with a "Z",
/// as described in the ITU-T Rec. X.680 | ISO/IEC 8824-1 clause on
/// GeneralizedTime.
/// </para><para>
/// 11.7.2 The seconds element shall always be present.
/// </para>
/// <para>
/// 11.7.3 The fractional-seconds elements, if present,
/// shall omit all trailing zeros; if the elements correspond to 0,
/// they shall be wholly omitted, and the decimal point element also
/// shall be omitted.</para>
/// </remarks>
public partial class Asn1GeneralizedTime : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return Asn1GeneralizedTime.CreatePrimitive(octetString.GetOctets());
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1GeneralizedTime), IBerTags.GeneralizedTime);

	/// <summary>return a generalized time from the passed in object</summary>
	/// <param name="obj">an ASN1GeneralizedTime or an object that can be converted into one.</param>
	/// <returns>an ASN1GeneralizedTime instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1GeneralizedTime GetInstance(object obj) {
		if (obj == null || obj is Asn1GeneralizedTime) {
			return (Asn1GeneralizedTime)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1GeneralizedTime) {
				return (Asn1GeneralizedTime)primitive;
			}
		}
		if (obj is byte[]) {
			try {
				return (Asn1GeneralizedTime)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new System.ArgumentException("encoding error in getInstance: " + Strings.Of(e));
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>return a Generalized Time object from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged false
	///                     otherwise.
	/// </param>
	/// <returns>an ASN1GeneralizedTime instance.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1GeneralizedTime GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1GeneralizedTime)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1GeneralizedTime GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1GeneralizedTime)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal readonly byte[] contents;

	/// <summary>
	/// The correct format for this is YYYYMMDDHHMMSS[.f]Z, or without the Z
	/// for local time, or Z+-HHMM on the end, for difference between local
	/// time and UTC time. The fractional second amount f must consist of at
	/// least one number with trailing zeroes removed.
	/// </summary>
	/// <param name="time">the time string.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if String is an illegal format.</remarks>
	public Asn1GeneralizedTime(string time) {
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(time);
		try {
			FromString(time);
		}
		catch (System.FormatException e) {
			throw new System.ArgumentException("invalid GeneralizedTime format", "time", e);
		}
	}

	/// <summary>Base constructor from a java.util.date object</summary>
	/// <param name="time">a date object representing the time of interest.</param>
	public Asn1GeneralizedTime(System.DateTime time) {
		this.contents = System.Text.Encoding.ASCII.GetBytes(time.ToUniversalTime().ToString("yyyyMMddHHmmss.FFFFFFFK", System.Globalization.CultureInfo.InvariantCulture));
	}

	/// <summary>
	/// Base constructor from a <c>Date</c> and an explicit <c>Locale</c>. The <c>locale</c>
	/// selects the calendar used by the underlying <c>SimpleDateFormat</c>. Most callers
	/// should prefer the simple <see cref="Asn1GeneralizedTime"/> form, which always formats
	/// under an English Gregorian locale (so the encoded year is the spec-mandated Gregorian
	/// one regardless of <c>Locale.getDefault()</c>, including on JVMs whose default uses a
	/// non-Gregorian calendar such as Thai Buddhist <c>th_TH_TH_#u-nu-thai</c> or Japanese
	/// Imperial <c>ja_JP_JP_#u-ca-japanese</c>). Reach for this <c>(Date, Locale)</c> form
	/// only when you need explicit control over the formatter's calendar.
	/// </summary>
	/// <param name="time">a date object representing the time of interest.</param>
	/// <param name="locale">the Locale whose calendar the underlying SimpleDateFormat should use.</param>
	public Asn1GeneralizedTime(Date time, Locale locale) {
		SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMddHHmmss'Z'", locale);
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		this.contents = global::Org.BouncyCastle.Utilities.Strings.ToByteArray(dateF.Format(time));
	}

	internal Asn1GeneralizedTime(byte[] bytes) {
		if (bytes.Length < 4) {
			throw new System.ArgumentException("GeneralizedTime string too short");
		}
		this.contents = bytes;
		if (!(IsDigit(0) && IsDigit(1) && IsDigit(2) && IsDigit(3))) {
			throw new System.ArgumentException("illegal characters in GeneralizedTime string");
		}
	}

	/// <summary>Return the time.</summary>
	/// <returns>The time string as it appeared in the encoded object.</returns>
	public virtual string TimeString {
		get {
			return global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
		}
	}

	/// <summary>
	/// return the time - always in the form of
	/// YYYYMMDDhhmmssGMT(+hh:mm|-hh:mm).
	/// </summary>
	/// <value>a String representation of the time.</value>
	/// <remarks>
	/// Normally in a certificate we would expect "Z" rather than "GMT",
	/// however adding the "GMT" means we can just use:
	/// <code>
	///     dateF = new SimpleDateFormat("yyyyMMddHHmmssz");
	/// </code>
	/// To read in the time and get a date which is compatible with our local
	/// time zone.
	/// </remarks>
	public virtual string Time {
		get {
			string stime = global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
			//
			// standardise the format.
			//
			if (stime[stime.Length - 1] == 'Z') {
				return stime.SubstringTo(0, stime.Length - 1) + "GMT+00:00";
			}
			else {
				int signPos = stime.Length - 6;
				char sign = stime[signPos];
				if ((sign == '-' || sign == '+') && stime.IndexOfOrdinal("GMT") == signPos - 3) {
					// already a GMT string!
					return stime;
				}
				signPos = stime.Length - 5;
				sign = stime[signPos];
				if (sign == '-' || sign == '+') {
					return stime.SubstringTo(0, signPos) + "GMT" + stime.SubstringTo(signPos, signPos + 3) + ":" + stime.Substring(signPos + 3);
				}
				signPos = stime.Length - 3;
				sign = stime[signPos];
				if (sign == '-' || sign == '+') {
					return stime.SubstringTo(0, signPos) + "GMT" + stime.Substring(signPos) + ":00";
				}
			}
			return stime + CalculateGMTOffset(stime);
		}
	}

	private string CalculateGMTOffset(string stime) {
		string sign = "+";
		TimeZone timeZone = TimeZone.GetDefault();
		int offset = timeZone.GetRawOffset();
		if (offset < 0) {
			sign = "-";
			offset = -offset;
		}
		int hours = offset / (60 * 60 * 1000);
		int minutes = (offset - (hours * 60 * 60 * 1000)) / (60 * 1000);
		try {
			if (timeZone.UseDaylightTime()) {
				if (HasFractionalSeconds()) {
					stime = PruneFractionalSeconds(stime);
				}
				SimpleDateFormat dateF = CalculateGMTDateFormat();
				if (timeZone.InDaylightTime(dateF.Parse(stime + "GMT" + sign + Convert(hours) + ":" + Convert(minutes)))) {
					hours += sign.Equals("+") ? 1 : -1;
				}
			}
		}
		catch (ParseException e) {
			// we'll do our best and ignore daylight savings
		}
		return "GMT" + sign + Convert(hours) + ":" + Convert(minutes);
	}

	private SimpleDateFormat CalculateGMTDateFormat() {
		SimpleDateFormat dateF;
		if (HasFractionalSeconds()) {
			dateF = new SimpleDateFormat("yyyyMMddHHmmss.SSSz", LocaleUtil.EN_Locale);
		}
		else if (HasSeconds()) {
			dateF = new SimpleDateFormat("yyyyMMddHHmmssz", LocaleUtil.EN_Locale);
		}
		else if (HasMinutes()) {
			dateF = new SimpleDateFormat("yyyyMMddHHmmz", LocaleUtil.EN_Locale);
		}
		else {
			dateF = new SimpleDateFormat("yyyyMMddHHz", LocaleUtil.EN_Locale);
		}
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		return dateF;
	}

	private string PruneFractionalSeconds(string origTime) {
		// java misinterprets extra digits as being milliseconds...
		string frac = origTime.Substring(14);
		int index;
		for (index = 1; index < frac.Length; index++) {
			char ch = frac[index];
			if (!('0' <= ch && ch <= '9')) {
				break;
			}
		}
		if (index - 1 > 3) {
			frac = frac.SubstringTo(0, 4) + frac.Substring(index);
			origTime = origTime.SubstringTo(0, 14) + frac;
		}
		else if (index - 1 == 1) {
			frac = frac.SubstringTo(0, index) + "00" + frac.Substring(index);
			origTime = origTime.SubstringTo(0, 14) + frac;
		}
		else if (index - 1 == 2) {
			frac = frac.SubstringTo(0, index) + "0" + frac.Substring(index);
			origTime = origTime.SubstringTo(0, 14) + frac;
		}
		return origTime;
	}

	private string Convert(int time) {
		if (time < 10) {
			return "0" + time;
		}
		return Integer.ToString(time);
	}

	public virtual Date Date {
		get {
			SimpleDateFormat dateF;
			string stime = global::Org.BouncyCastle.Utilities.Strings.FromByteArray(contents);
			string d = stime;
			if (stime.EndsWithOrdinal("Z")) {
				if (HasFractionalSeconds()) {
					dateF = new SimpleDateFormat("yyyyMMddHHmmss.SSS'Z'", LocaleUtil.EN_Locale);
				}
				else if (HasSeconds()) {
					dateF = new SimpleDateFormat("yyyyMMddHHmmss'Z'", LocaleUtil.EN_Locale);
				}
				else if (HasMinutes()) {
					dateF = new SimpleDateFormat("yyyyMMddHHmm'Z'", LocaleUtil.EN_Locale);
				}
				else {
					dateF = new SimpleDateFormat("yyyyMMddHH'Z'", LocaleUtil.EN_Locale);
				}
				dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
			}
			else if (stime.IndexOfOrdinal('-') > 0 || stime.IndexOfOrdinal('+') > 0) {
				d = this.Time;
				dateF = CalculateGMTDateFormat();
			}
			else {
				if (HasFractionalSeconds()) {
					dateF = new SimpleDateFormat("yyyyMMddHHmmss.SSS", LocaleUtil.EN_Locale);
				}
				else if (HasSeconds()) {
					dateF = new SimpleDateFormat("yyyyMMddHHmmss", LocaleUtil.EN_Locale);
				}
				else if (HasMinutes()) {
					dateF = new SimpleDateFormat("yyyyMMddHHmm", LocaleUtil.EN_Locale);
				}
				else {
					dateF = new SimpleDateFormat("yyyyMMddHH", LocaleUtil.EN_Locale);
				}
				dateF.SetTimeZone(new SimpleTimeZone(0, TimeZone.GetDefault().GetID()));
			}
			if (HasFractionalSeconds()) {
				d = PruneFractionalSeconds(d);
			}
			return dateF.Parse(d);
		}
	}

	protected virtual bool HasFractionalSeconds() {
		for (int i = 0; i != contents.Length; i++) {
			if (contents[i] == '.') {
				if (i == 14) {
					return true;
				}
			}
		}
		return false;
	}

	protected virtual bool HasSeconds() {
		return IsDigit(12) && IsDigit(13);
	}

	protected virtual bool HasMinutes() {
		return IsDigit(10) && IsDigit(11);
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
		@out.WriteEncodingDL(withTag, IBerTags.GeneralizedTime, contents);
	}

	internal override Asn1Object ToDERObject() {
		// BC stays lenient on read - non-DER GeneralizedTime (e.g. missing seconds, a fraction
		// with trailing zeros, '+hhmm' offset in place of 'Z') is parsed without complaint.
		// When emitting DER, however, the primitive's contents must conform to X.690 sec. 11.7
		// / RFC 5280 sec. 4.1.2.5.2. Setting Properties.ASN1_ALLOW_NON_DER_TIME to "false"
		// enforces that on write to a DEROutputStream (default "true"/unset preserves the
		// historical pass-through).
		if (!Properties.IsOverrideSet(Properties.Asn1AllowNonDerTime, true) && !IsDERGeneralizedTime(contents)) {
			throw new DerEncodingException("cannot emit GeneralizedTime as DER: not in DER format (see Properties.ASN1_ALLOW_NON_DER_TIME)");
		}
		return new DerGeneralizedTime(contents);
	}

	public override bool Asn1Equals(Asn1Object o) {
		if (!(o is Asn1GeneralizedTime)) {
			return false;
		}
		return Arrays.AreEqual(contents, ((Asn1GeneralizedTime)o).contents);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(contents);
	}

	internal static Asn1GeneralizedTime CreatePrimitive(byte[] contents) {
		// Parse path (ASN1InputStream / getInstance(byte[]) / implicit-tag decode): reject
		// structurally malformed content - non-digit or out-of-range fields, illegal lengths,
		// missing/garbage terminators - that the lenient constructor would otherwise accept and
		// that getDate() would turn into a nonsensical Date or fail on. Programmatic construction
		// (String/Date constructors) and DER re-encoding (toDERObject) do not pass through here.
		// The message deliberately omits the raw content (it may carry control characters).
		if (!Asn1TimeFormat.IsValidGeneralizedTime(contents)) {
			throw new System.ArgumentException("invalid GeneralizedTime format");
		}
		return new Asn1GeneralizedTime(contents);
	}

	/// <summary>
	/// DER GeneralizedTime (X.690 sec. 11.7): the seconds element is always present, the value
	/// is terminated by "Z", and any fractional-seconds component uses a "." separator with no
	/// trailing zeros, i.e. "YYYYMMDDHHMMSSZ" or "YYYYMMDDHHMMSS.f...Z".
	/// </summary>
	private static bool IsDERGeneralizedTime(byte[] contents) {
		int len = contents.Length;
		if (len < 15 || contents[len - 1] != 'Z') {
			return false;
		}
		// YYYYMMDDHHMMSS - 14 digits, seconds always present
		for (int i = 0; i != 14; i++) {
			if ((sbyte)contents[i] < '0' || (sbyte)contents[i] > '9') {
				return false;
			}
		}
		if (len == 15) {
			return true;
		}
		// fractional seconds: '.' then one or more digits with no trailing zero, then 'Z'
		if (contents[14] != '.' || len < 17) {
			return false;
		}
		for (int i = 15; i != len - 1; i++) {
			if ((sbyte)contents[i] < '0' || (sbyte)contents[i] > '9') {
				return false;
			}
		}
		return contents[len - 2] != '0';
	}
}
