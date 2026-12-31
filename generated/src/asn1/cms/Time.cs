namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1UtcTime = Org.BouncyCastle.Asn1.Asn1UtcTime;
using DerGeneralizedTime = Org.BouncyCastle.Asn1.DerGeneralizedTime;
using DerUtcTime = Org.BouncyCastle.Asn1.DerUtcTime;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using LocaleUtil = Org.BouncyCastle.Asn1.LocaleUtil;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-11.3">RFC 5652</see>:
/// Dual-mode timestamp format producing either UTCTIme or GeneralizedTime.
/// </summary>
/// <remarks>
/// <para>
/// <code>
/// Time ::= CHOICE {
///     utcTime        UTCTime,
///     generalTime    GeneralizedTime }
/// </code>
/// </para><para>
/// This has a constructor using java.util.Date for input which generates
/// a <see cref="DerUtcTime">DERUTCTime</see> object if the
/// supplied datetime is in range 1950-01-01-00:00:00 UTC until 2049-12-31-23:59:60 UTC.
/// If the datetime value is outside that range, the generated object will be
/// <see cref="DerGeneralizedTime">DERGeneralizedTime</see>.</para>
/// </remarks>
public partial class Time : Asn1Encodable, IAsn1Choice {
	internal Asn1Object time;

	public static Time GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.ExplicitBaseObject);
	}

	private Time(Asn1Object time) {
		if (!(time is Asn1UtcTime) && !(time is Asn1GeneralizedTime)) {
			throw new System.ArgumentException("unknown object passed to Time");
		}
		this.time = time;
	}

	/// <summary>
	/// Creates a time object from a given date - if the date is between 1950
	/// and 2049 a UTCTime object is generated, otherwise a GeneralizedTime
	/// is used.
	/// </summary>
	/// <param name="time">a date object representing the time of interest.</param>
	public Time(System.DateTime time) {
		global::Org.BouncyCastle.Sharpen.Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
		SimpleTimeZone tz = new SimpleTimeZone(0, "Z");
		SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMddHHmmss", LocaleUtil.EN_Locale);
		dateF.SetTimeZone(tz);
		string d = dateF.Format(time_) + "Z";
		int year = Integer.ParseInt(d.SubstringTo(0, 4));
		if (year < 1950 || year > 2049) {
			this.time = new DerGeneralizedTime(d);
		}
		else {
			this.time = new DerUtcTime(d.Substring(2));
		}
	}

	/// <summary>
	/// Creates a time object from a given date and locale - if the date is between 1950
	/// and 2049 a UTCTime object is generated, otherwise a GeneralizedTime
	/// is used. You may need to use this constructor if the default locale
	/// doesn't use a Gregorian calender so that the GeneralizedTime produced is compatible with other ASN.1 implementations.
	/// </summary>
	/// <param name="time">a date object representing the time of interest.</param>
	/// <param name="locale">an appropriate Locale for producing an ASN.1 GeneralizedTime value.</param>
	public Time(global::Org.BouncyCastle.Sharpen.Date time, Locale locale) {
		SimpleTimeZone tz = new SimpleTimeZone(0, "Z");
		SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMddHHmmss", locale);
		dateF.SetTimeZone(tz);
		string d = dateF.Format(time) + "Z";
		int year = Integer.ParseInt(d.SubstringTo(0, 4));
		if (year < 1950 || year > 2049) {
			this.time = new DerGeneralizedTime(d);
		}
		else {
			this.time = new DerUtcTime(d.Substring(2));
		}
	}

	/// <summary>Return a Time object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="Time"/> object
	/// </description></item><item><description> <see cref="DerUtcTime">DERUTCTime</see> object
	/// </description></item><item><description> <see cref="DerGeneralizedTime">DERGeneralizedTime</see> object
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static Time GetInstance(object obj) {
		if (obj == null || obj is Time) {
			return (Time)obj;
		}
		else if (obj is Asn1UtcTime) {
			return new Time((Asn1UtcTime)obj);
		}
		else if (obj is Asn1GeneralizedTime) {
			return new Time((Asn1GeneralizedTime)obj);
		}
		throw new System.ArgumentException("unknown object in factory: " + obj.GetType().GetName());
	}

	/// <summary>Get the date and time as a String in full form century format.</summary>
	public virtual string GetTime() {
		if (time is Asn1UtcTime) {
			return ((Asn1UtcTime)time).AdjustedTime;
		}
		else {
			return ((Asn1GeneralizedTime)time).Time;
		}
	}

	/// <summary>Get java.util.Date version of date+time.</summary>
	public virtual System.DateTime Date {
		get {
			try {
				if (time is Asn1UtcTime) {
					return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(((Asn1UtcTime)time).AdjustedDate);
				}
				else {
					return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(((Asn1GeneralizedTime)time).Date);
				}
			}
			catch (ParseException e) {
				// this should never happen
				throw Exceptions.IllegalStateException("invalid date string", e);
			}
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return time;
	}
}
