namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using Sha512tDigest = Org.BouncyCastle.Crypto.Digests.Sha512tDigest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Basic 20 byte finger print class.</summary>
public partial class Fingerprint {
	private static char[] encodingTable = new char[] { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };

	private readonly byte[] fingerprint;

	/// <summary>
	/// Base constructor - use SHAKE-256 (160 bits). This is the recommended one as it is also
	/// produced by the FIPS API.
	/// </summary>
	/// <param name="source">original data to calculate the fingerprint from.</param>
	public Fingerprint(byte[] source) : this(source, 160) {
	}

	/// <summary>
	/// Constructor with length - use SHAKE-256 (bitLength bits). This is the recommended one as it is also
	/// produced by the FIPS API.
	/// </summary>
	/// <param name="source">original data to calculate the fingerprint from.</param>
	public Fingerprint(byte[] source, int bitLength) {
		this.fingerprint = CalculateFingerprint(source, bitLength);
	}

	/// <summary>Base constructor - for backwards compatibility.</summary>
	/// <param name="source">original data to calculate the fingerprint from.</param>
	/// <param name="useSHA512t">use the old SHA512/160 calculation.</param>
	/// <remarks>Deprecated. use the SHAKE only version.</remarks>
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

	/// <summary>
	/// Return a byte array containing a calculated fingerprint for the passed in input data.
	/// This calculation is compatible with the BC FIPS API.
	/// </summary>
	/// <param name="input">data to base the fingerprint on.</param>
	/// <returns>a byte array containing a 160 bit fingerprint.</returns>
	public static byte[] CalculateFingerprint(byte[] input) {
		return CalculateFingerprint(input, 160);
	}

	/// <summary>
	/// Return a byte array containing a calculated fingerprint for the passed in input data.
	/// This calculation is compatible with the BC FIPS API.
	/// </summary>
	/// <param name="input">data to base the fingerprint on.</param>
	/// <param name="bitLength">bit length of finger print to be produced.</param>
	/// <returns>a byte array containing a 20 byte fingerprint.</returns>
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

	/// <summary>
	/// Return a byte array containing a calculated fingerprint for the passed in input data.
	/// The fingerprint is based on SHA512/160.
	/// </summary>
	/// <param name="input">data to base the fingerprint on.</param>
	/// <returns>a byte array containing a 20 byte fingerprint.</returns>
	/// <remarks>Deprecated. use the SHAKE based version.</remarks>
	public static byte[] CalculateFingerprintSHA512_160(byte[] input) {
		Sha512tDigest digest = new Sha512tDigest(160);
		digest.BlockUpdate(input, 0, input.Length);
		byte[] rv = new byte[digest.GetDigestSize()];
		digest.DoFinal(rv, 0);
		return rv;
	}
}
