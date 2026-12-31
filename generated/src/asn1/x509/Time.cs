namespace Org.BouncyCastle.Asn1.X509;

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

public partial class Time : Asn1Encodable, IAsn1Choice {
	internal Asn1Object time;

	public static Time GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.ExplicitBaseObject);
	}

	public Time(Asn1Object time) {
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
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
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
	/// and 2049 a UTCTime object is generated, otherwise a GeneralizedTime is used. The
	/// <c>locale</c> selects the calendar used by the underlying <c>SimpleDateFormat</c>.
	/// Most callers should prefer the simple <see cref="Time"/> form, which always formats
	/// under an English Gregorian locale (so the encoded year is the spec-mandated Gregorian
	/// one regardless of <c>Locale.getDefault()</c>, including on JVMs whose default uses
	/// a non-Gregorian calendar such as Thai Buddhist <c>th_TH_TH_#u-nu-thai</c> or
	/// Japanese Imperial <c>ja_JP_JP_#u-ca-japanese</c>). Reach for this <c>(Date, Locale)</c>
	/// form only when you need explicit control over the formatter's calendar.
	/// </summary>
	/// <param name="time">a date object representing the time of interest.</param>
	/// <param name="locale">the Locale whose calendar the underlying SimpleDateFormat should use.</param>
	public Time(Date time, Locale locale) {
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

	public virtual string GetTime() {
		if (time is Asn1UtcTime) {
			return ((Asn1UtcTime)time).AdjustedTime;
		}
		else {
			return ((Asn1GeneralizedTime)time).Time;
		}
	}

	public virtual Date Date {
		get {
			try {
				if (time is Asn1UtcTime) {
					return ((Asn1UtcTime)time).AdjustedDate;
				}
				else {
					return ((Asn1GeneralizedTime)time).Date;
				}
			}
			catch (ParseException e) {
				// this should never happen
				throw Exceptions.IllegalStateException("invalid date string", e);
			}
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// Time ::= CHOICE {
	///             utcTime        UTCTime,
	///             generalTime    GeneralizedTime }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return time;
	}


}
