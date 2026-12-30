namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using Sha512tDigest = Org.BouncyCastle.Crypto.Digests.Sha512tDigest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/*
 * Basic 20 byte finger print class.
 */
public partial class Fingerprint {
	private static char[] encodingTable = new char[] { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };

	private readonly byte[] fingerprint;

	/*
	 * Base constructor - use SHAKE-256 (160 bits). This is the recommended one as it is also
	 * produced by the FIPS API.
	 *
	 * @param source original data to calculate the fingerprint from.
	 */
	public Fingerprint(byte[] source) : this(source, 160) {
	}

	/*
	 * Constructor with length - use SHAKE-256 (bitLength bits). This is the recommended one as it is also
	 * produced by the FIPS API.
	 *
	 * @param source original data to calculate the fingerprint from.
	 */
	public Fingerprint(byte[] source, int bitLength) {
		this.fingerprint = CalculateFingerprint(source, bitLength);
	}

	/*
	 * Base constructor - for backwards compatibility.
	 *
	 * @param source original data to calculate the fingerprint from.
	 * @param useSHA512t use the old SHA512/160 calculation.
	 * @deprecated use the SHAKE only version.
	 */
	public Fingerprint(byte[] source, bool useSHA512t) {
		if (useSHA512t) {
			this.fingerprint = CalculateFingerprintSHA512_160(source);
		}
		else {
			this.fingerprint = CalculateFingerprint(source);
		}
	}

	public virtual byte[] GetFingerprint() {
		return Arrays.Clone(fingerprint);
	}

	public override string ToString() {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i != fingerprint.Length; i++) {
			if (i > 0) {
				sb.Append(":");
			}
			sb.Append(encodingTable[((sbyte)fingerprint[i] >>> 4) & 0xf]);
			sb.Append(encodingTable[fingerprint[i] & 0x0f]);
		}
		return sb.ToString();
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is Fingerprint) {
			return Arrays.AreEqual(((Fingerprint)o).fingerprint, fingerprint);
		}
		return false;
	}

	public override int GetHashCode() {
		return Arrays.HashCode(fingerprint);
	}

	/*
	 * Return a byte array containing a calculated fingerprint for the passed in input data.
	 * This calculation is compatible with the BC FIPS API.
	 *
	 * @param input data to base the fingerprint on.
	 * @return a byte array containing a 160 bit fingerprint.
	 */
	public static byte[] CalculateFingerprint(byte[] input) {
		return CalculateFingerprint(input, 160);
	}

	/*
	 * Return a byte array containing a calculated fingerprint for the passed in input data.
	 * This calculation is compatible with the BC FIPS API.
	 *
	 * @param input data to base the fingerprint on.
	 * @param bitLength bit length of finger print to be produced.
	 * @return a byte array containing a 20 byte fingerprint.
	 */
	public static byte[] CalculateFingerprint(byte[] input, int bitLength) {
		if (bitLength % 8 != 0) {
			throw new System.ArgumentException("bitLength must be a multiple of 8");
		}
		ShakeDigest digest = new ShakeDigest(256);
		digest.BlockUpdate(input, 0, input.Length);
		byte[] rv = new byte[bitLength / 8];
		digest.OutputFinal(rv, 0, bitLength / 8);
		return rv;
	}

	/*
	 * Return a byte array containing a calculated fingerprint for the passed in input data.
	 * The fingerprint is based on SHA512/160.
	 *
	 * @param input data to base the fingerprint on.
	 * @return a byte array containing a 20 byte fingerprint.
	 * @deprecated use the SHAKE based version.
	 */
	public static byte[] CalculateFingerprintSHA512_160(byte[] input) {
		Sha512tDigest digest = new Sha512tDigest(160);
		digest.BlockUpdate(input, 0, input.Length);
		byte[] rv = new byte[digest.GetDigestSize()];
		digest.DoFinal(rv, 0);
		return rv;
	}
}
