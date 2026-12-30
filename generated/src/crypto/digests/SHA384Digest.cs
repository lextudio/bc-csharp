namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * FIPS 180-2 implementation of SHA-384.
 *
 * <pre>
 *         block  word  digest
 * SHA-1   512    32    160
 * SHA-256 512    32    256
 * SHA-384 1024   64    384
 * SHA-512 1024   64    512
 * </pre>
 */
public partial class Sha384Digest : LongDigest {
	private const int DIGEST_LENGTH = 48;

	/*
	 * Standard constructor
	 */
	public Sha384Digest() : this(CryptoServicePurpose.ANY) {
	}

	/*
	 * Standard constructor, with purpose
	 */
	public Sha384Digest(CryptoServicePurpose purpose) : base(purpose) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		Reset();
	}

	/*
	 * Copy constructor.  This will copy the state of the provided
	 * message digest.
	 */
	public Sha384Digest(Sha384Digest t) : base(t) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	/*
	 * State constructor - create a digest initialised with the state of a previous one.
	 *
	 * @param encodedState the encoded state from the originating digest.
	 */
	public Sha384Digest(byte[] encodedState) : base(CryptoServicePurpose.ForCode((sbyte)encodedState[encodedState.Length - 1])) {
		RestoreState(encodedState);
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	public override string AlgorithmName {
		get {
			return "SHA-384";
		}
	}

	public override int GetDigestSize() {
		return DIGEST_LENGTH;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		Finish();
		Pack.LongToBigEndian(H1, @out, outOff);
		Pack.LongToBigEndian(H2, @out, outOff + 8);
		Pack.LongToBigEndian(H3, @out, outOff + 16);
		Pack.LongToBigEndian(H4, @out, outOff + 24);
		Pack.LongToBigEndian(H5, @out, outOff + 32);
		Pack.LongToBigEndian(H6, @out, outOff + 40);
		Reset();
		return DIGEST_LENGTH;
	}

	/*
	 * reset the chaining variables
	 */
	public override void Reset() {
		base.Reset();
		/* SHA-384 initial hash value
		 * The first 64 bits of the fractional parts of the square roots
		 * of the 9th through 16th prime numbers
		 */
		H1 = unchecked((long)0xcbbb9d5dc1059ed8UL);
		H2 = 0x629a292a367cd507L;
		H3 = unchecked((long)0x9159015a3070dd17UL);
		H4 = 0x152fecd8f70e5939L;
		H5 = 0x67332667ffc00b31L;
		H6 = unchecked((long)0x8eb44a8768581511UL);
		H7 = unchecked((long)0xdb0c2e0d64f98fa7UL);
		H8 = 0x47b5481dbefa4fa4L;
	}

	public override IMemoable Copy() {
		return new Sha384Digest(this);
	}

	public override void Reset(IMemoable other) {
		Sha384Digest d = (Sha384Digest)other;
		base.CopyIn(d);
	}

	public override byte[] GetEncodedState() {
		byte[] encoded = new byte[GetEncodedStateSize() + 1];
		base.PopulateState(encoded);
		encoded[encoded.Length - 1] = (byte)purpose.GetCode();
		return encoded;
	}

	protected override ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, 256, purpose);
	}
}
