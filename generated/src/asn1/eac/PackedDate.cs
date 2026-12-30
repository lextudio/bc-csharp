namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * EAC encoding date object
 */
public partial class PackedDate {
	private byte[] time;

	public PackedDate(string time) {
		this.time = Convert(time);
	}

	/*
	 * Base constructor from a java.util.date object.
	 *
	 * @param time a date object representing the time of interest.
	 */
	public PackedDate(Date time) {
		SimpleDateFormat dateF = new SimpleDateFormat("yyMMdd'Z'");
		dateF.SetTimeZone(new SimpleTimeZone(0, "Z"));
		this.time = Convert(dateF.Format(time));
	}

	/*
	 * Base constructor from a java.util.date object. You may need to use this constructor if the default locale
	 * doesn't use a Gregorian calender so that the PackedDate produced is compatible with other ASN.1 implementations.
	 *
	 * @param time a date object representing the time of interest.
	 * @param locale an appropriate Locale for producing an ASN.1 GeneralizedTime value.
	 */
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

	/*
	 * return the time as a date based on whatever a 2 digit year will return. For
	 * standardised processing use getAdjustedDate().
	 *
	 * @return the resulting date
	 * @throws java.text.ParseException if the date string cannot be parsed.
	 */
	public virtual Date GetDate() {
		SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMdd");
		return dateF.Parse("20" + ToString());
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

	public virtual byte[] GetEncoding() {
		return Arrays.Clone(time);
	}
}
