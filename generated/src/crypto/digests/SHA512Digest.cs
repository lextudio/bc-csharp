namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>FIPS 180-2 implementation of SHA-512.</summary>
/// <remarks>
/// <code>
///         block  word  digest
/// SHA-1   512    32    160
/// SHA-256 512    32    256
/// SHA-384 1024   64    384
/// SHA-512 1024   64    512
/// </code>
/// </remarks>
public partial class Sha512Digest : LongDigest {
	private const int DIGEST_LENGTH = 64;

	/// <summary>Standard constructor</summary>
	public Sha512Digest() : this(CryptoServicePurpose.Any) {
	}

	/// <summary>Standard constructor, with purpose</summary>
	public Sha512Digest(CryptoServicePurpose purpose) : base(purpose) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		Reset();
	}

	/// <summary>
	/// Copy constructor.  This will copy the state of the provided
	/// message digest.
	/// </summary>
	public Sha512Digest(Sha512Digest t) : base(t) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	/// <summary>State constructor - create a digest initialised with the state of a previous one.</summary>
	/// <param name="encodedState">the encoded state from the originating digest.</param>
	public Sha512Digest(byte[] encodedState) : base(CryptoServicePurpose.ForCode((sbyte)encodedState[encodedState.Length - 1])) {
		RestoreState(encodedState);
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
	}

	public override string AlgorithmName {
		get {
			return "SHA-512";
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
		Pack.LongToBigEndian(H7, @out, outOff + 48);
		Pack.LongToBigEndian(H8, @out, outOff + 56);
		Reset();
		return DIGEST_LENGTH;
	}

	/// <summary>reset the chaining variables</summary>
	public override void Reset() {
		base.Reset();
		/* SHA-512 initial hash value
		 * The first 64 bits of the fractional parts of the square roots
		 * of the first eight prime numbers
		 */
		H1 = 0x6a09e667f3bcc908L;
		H2 = unchecked((long)0xbb67ae8584caa73bUL);
		H3 = 0x3c6ef372fe94f82bL;
		H4 = unchecked((long)0xa54ff53a5f1d36f1UL);
		H5 = 0x510e527fade682d1L;
		H6 = unchecked((long)0x9b05688c2b3e6c1fUL);
		H7 = 0x1f83d9abfb41bd6bL;
		H8 = 0x5be0cd19137e2179L;
	}

	public override IMemoable Copy() {
		return new Sha512Digest(this);
	}

	public override void Reset(IMemoable other) {
		Sha512Digest d = (Sha512Digest)other;
		CopyIn(d);
	}

	public override byte[] EncodedState {
		get {
			byte[] encoded = new byte[EncodedStateSize + 1];
			base.PopulateState(encoded);
			encoded[encoded.Length - 1] = (byte)purpose.Code;
			return encoded;
		}
	}

	protected override ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, 256, purpose);
	}
}
