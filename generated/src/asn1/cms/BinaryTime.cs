namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/*
 * <a href="https://tools.ietf.org/html/rfc6019">RFC 6019</a> {@code BinaryTime}
 * type — the unsigned integer count of seconds since 1970-01-01T00:00:00Z (UTC).
 * <pre>
 * BinaryTime ::= INTEGER (0..MAX)
 * </pre>
 * Used by other LAMPS specifications that need a compact, monotonically
 * increasing time value as part of an ASN.1 structure (e.g. RFC 9763
 * {@link RequesterCertificate#getRequestTime() RequesterCertificate.requestTime}).
 * The companion {@code id-aa-binarySigningTime} CMS signed attribute OID is
 * available as
 * {@link org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers#pkcs_9_at_binarySigningTime}.
 */
public partial class BinaryTime : Asn1Encodable {
	private readonly DerInteger time;

	public static BinaryTime GetInstance(object obj) {
		if (obj is BinaryTime) {
			return (BinaryTime)obj;
		}
		if (obj != null) {
			return new BinaryTime(DerInteger.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Construct a BinaryTime carrying the seconds-since-epoch of the supplied
	 * {@link Date}. Sub-second components are discarded by truncation toward
	 * negative infinity (consistent with {@link Date#getTime()} / 1000).
	 *
	 * @throws IllegalArgumentException if {@code date} is before the epoch
	 *         (RFC 6019 prohibits negative values).
	 */
	public BinaryTime(System.DateTime date) {
		Date date_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(date);
		long millis = date_.GetTime();
		long seconds = millis >= 0 ? millis / 1000 : (millis - 999) / 1000;
		if (seconds < 0) {
			throw new System.ArgumentOutOfRangeException("date", "cannot be before the epoch");
		}
		this.time = new DerInteger(seconds);
	}

	/*
	 * Construct a BinaryTime carrying the supplied count of seconds since
	 * 1970-01-01T00:00:00Z (UTC).
	 *
	 * @throws IllegalArgumentException if {@code seconds} is negative.
	 */
	public BinaryTime(long seconds) {
		if (seconds < 0) {
			throw new System.ArgumentOutOfRangeException("seconds", "cannot be negative");
		}
		this.time = new DerInteger(seconds);
	}

	public BinaryTime(DerInteger time) {
		if (time == null) {
			throw new System.ArgumentNullException(null, "'time' cannot be null");
		}
		if (time.IsNegative) {
			throw new System.ArgumentOutOfRangeException("time", "cannot be negative");
		}
		this.time = time;
	}

	/*
	 * @return the encoded value as a count of seconds since the Unix epoch.
	 *         May exceed {@code Long.MAX_VALUE} on a wildly out-of-range
	 *         encoding; callers that only need a Date may prefer
	 *         {@link #toDate()} which rejects unrepresentable values.
	 */
	public virtual DerInteger Time {
		get {
			return time;
		}
	}

	/*
	 * Convert the encoded value to a {@link Date}.
	 *
	 * @throws ArithmeticException if the seconds value does not fit in a
	 *         {@code long} after multiplication by 1000.
	 */
	public virtual Date ToDate() {
		try {
			long seconds = time.LongValueExact;
			if (seconds <= Long.MAX_VALUE / 1000L) {
				return new Date(seconds * 1000L);
			}
		}
		catch (System.ArithmeticException e) {
		}
		throw new System.ArithmeticException("BinaryTime out of Date range");
	}

	public override Asn1Object ToAsn1Object() {
		return time;
	}
}
