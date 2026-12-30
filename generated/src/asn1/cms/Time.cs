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

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-11.3">RFC 5652</a>:
 * Dual-mode timestamp format producing either UTCTIme or GeneralizedTime.
 * <p>
 * <pre>
 * Time ::= CHOICE {
 *     utcTime        UTCTime,
 *     generalTime    GeneralizedTime }
 * </pre>
 * <p>
 * This has a constructor using java.util.Date for input which generates
 * a {@link org.bouncycastle.asn1.DERUTCTime DERUTCTime} object if the
 * supplied datetime is in range 1950-01-01-00:00:00 UTC until 2049-12-31-23:59:60 UTC.
 * If the datetime value is outside that range, the generated object will be
 * {@link org.bouncycastle.asn1.DERGeneralizedTime DERGeneralizedTime}.
 */
public partial class Time : Asn1Encodable, IAsn1Choice {
	internal Asn1Object time;

	public static Time GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.GetExplicitBaseObject());
	}

	private Time(Asn1Object time) {
		if (!(time is Asn1UtcTime) && !(time is Asn1GeneralizedTime)) {
			throw new System.ArgumentException("unknown object passed to Time");
		}
		this.time = time;
	}

	/*
	 * Creates a time object from a given date - if the date is between 1950
	 * and 2049 a UTCTime object is generated, otherwise a GeneralizedTime
	 * is used.
	 *
	 * @param time a date object representing the time of interest.
	 */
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

	/*
	 * Creates a time object from a given date and locale - if the date is between 1950
	 * and 2049 a UTCTime object is generated, otherwise a GeneralizedTime
	 * is used. You may need to use this constructor if the default locale
	 * doesn't use a Gregorian calender so that the GeneralizedTime produced is compatible with other ASN.1 implementations.
	 *
	 * @param time a date object representing the time of interest.
	 * @param locale an appropriate Locale for producing an ASN.1 GeneralizedTime value.
	 */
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

	/*
	 * Return a Time object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link Time} object
	 * <li> {@link org.bouncycastle.asn1.DERUTCTime DERUTCTime} object
	 * <li> {@link org.bouncycastle.asn1.DERGeneralizedTime DERGeneralizedTime} object
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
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

	/*
	 * Get the date and time as a String in full form century format.
	 */
	public virtual string GetTime() {
		if (time is Asn1UtcTime) {
			return ((Asn1UtcTime)time).GetAdjustedTime();
		}
		else {
			return ((Asn1GeneralizedTime)time).GetTime();
		}
	}

	/*
	 * Get java.util.Date version of date+time.
	 */
	public virtual System.DateTime Date {
		get {
			try {
				if (time is Asn1UtcTime) {
					return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(((Asn1UtcTime)time).GetAdjustedDate());
				}
				else {
					return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(((Asn1GeneralizedTime)time).GetDate());
				}
			}
			catch (ParseException e) {
				// this should never happen
				throw Exceptions.IllegalStateException("invalid date string", e);
			}
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return time;
	}
}
