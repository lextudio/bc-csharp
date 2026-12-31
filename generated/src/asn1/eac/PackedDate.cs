namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>EAC encoding date object</summary>
public partial class PackedDate {
	private byte[] time;

	public PackedDate(string time) {
		this.time = Convert(time);
	}

	/// <summary>Base constructor from a java.util.date object.</summary>
	/// <param name="time">a date object representing the time of interest.</param>
	public PackedDate(Date time) {
		SimpleDateFormat dateF = new SimpleDateFormat("yyMMdd'Z'");
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		this.time = Convert(dateF.Format(time));
	}

	/// <summary>
	/// Base constructor from a java.util.date object. You may need to use this constructor if the default locale
	/// doesn't use a Gregorian calender so that the PackedDate produced is compatible with other ASN.1 implementations.
	/// </summary>
	/// <param name="time">a date object representing the time of interest.</param>
	/// <param name="locale">an appropriate Locale for producing an ASN.1 GeneralizedTime value.</param>
	public PackedDate(Date time, Locale locale) {
		SimpleDateFormat dateF = new SimpleDateFormat("yyMMdd'Z'", locale);
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		this.time = Convert(dateF.Format(time));
	}

	internal PackedDate(byte[] bytes) {
		this.time = bytes;
	}

	private byte[] Convert(string sTime) {
		char[] digs = sTime.ToCharArray();
		byte[] date = new byte[6];
		for (int i = 0; i != 6; i++) {
			date[i] = (byte)(digs[i] - '0');
		}
		return date;
	}

	/// <summary>
	/// return the time as a date based on whatever a 2 digit year will return. For
	/// standardised processing use getAdjustedDate().
	/// </summary>
	/// <value>the resulting date</value>
	/// <remarks>Throws <c>java.text.ParseException</c> if the date string cannot be parsed.</remarks>
	public virtual Date Date {
		get {
			SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMdd");
			return dateF.Parse("20" + ToString());
		}
	}

	public override int GetHashCode() {
		return Arrays.HashCode(time);
	}

	public override bool Equals(object o) {
		if (!(o is PackedDate)) {
			return false;
		}
		PackedDate other = (PackedDate)o;
		return Arrays.AreEqual(time, other.time);
	}

	public override string ToString() {
		char[] dateC = new char[time.Length];
		for (int i = 0; i != dateC.Length; i++) {
			dateC[i] = (char)((time[i] & 0xff) + '0');
		}
		return Strings.New(dateC);
	}

	public virtual byte[] Encoding {
		get {
			return Arrays.Clone(time);
		}
	}
}
