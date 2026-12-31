namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using BitsOfSecurityConstraint = Org.BouncyCastle.Crypto.Constraints.BitsOfSecurityConstraint;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using MemoableResetException = Org.BouncyCastle.Utilities.MemoableResetException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>FIPS 180-4 implementation of SHA-512/t</summary>
/// <remarks>
/// Note: SHA-512/224 provides 112 bits of security (NIST IR 8547, Table 8) and is disallowed
/// under SP 800-131A after 2030. A
/// <see cref="BitsOfSecurityConstraint"/> of 128 refuses it.
/// </remarks>
public partial class Sha512tDigest : LongDigest {
	private int digestLength;

	// non-final due to old flow analyser.
	private long H1t;

	private long H2t;

	private long H3t;

	private long H4t;

	private long H5t;

	private long H6t;

	private long H7t;

	private long H8t;

	/// <summary>Standard constructor</summary>
	public Sha512tDigest(int bitLength) : this(bitLength, CryptoServicePurpose.Any) {
	}

	public Sha512tDigest(int bitLength, CryptoServicePurpose purpose) {
		if (bitLength >= 512) {
			throw new System.ArgumentException("bitLength cannot be >= 512");
		}
		if (bitLength % 8 != 0) {
			throw new System.ArgumentException("bitLength needs to be a multiple of 8");
		}
		if (bitLength == 384) {
			throw new System.ArgumentException("bitLength cannot be 384 use SHA384 instead");
		}
		this.digestLength = bitLength / 8;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		TIvGenerate(digestLength * 8);
		Reset();
	}

	/// <summary>
	/// Copy constructor.  This will copy the state of the provided
	/// message digest.
	/// </summary>
	public Sha512tDigest(Sha512tDigest t) : base(t) {
		this.digestLength = t.digestLength;
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		Reset(t);
	}

	public Sha512tDigest(byte[] encodedState) : this(ReadDigestLength(encodedState), CryptoServicePurpose.ForCode((sbyte)encodedState[encodedState.Length - 1])) {
		CryptoServicesRegistrar.CheckConstraints(CryptoServiceProperties());
		RestoreState(encodedState);
	}

	private static int ReadDigestLength(byte[] encodedState) {
		return Pack.BigEndianToInt(encodedState, encodedState.Length - 5);
	}

	public override string AlgorithmName {
		get {
			return "SHA-512/" + Integer.ToString(digestLength * 8);
		}
	}

	public override int GetDigestSize() {
		return digestLength;
	}

	public override int DoFinal(byte[] @out, int outOff) {
		Finish();
		LongToBigEndian(H1, @out, outOff, digestLength);
		LongToBigEndian(H2, @out, outOff + 8, digestLength - 8);
		LongToBigEndian(H3, @out, outOff + 16, digestLength - 16);
		LongToBigEndian(H4, @out, outOff + 24, digestLength - 24);
		LongToBigEndian(H5, @out, outOff + 32, digestLength - 32);
		LongToBigEndian(H6, @out, outOff + 40, digestLength - 40);
		LongToBigEndian(H7, @out, outOff + 48, digestLength - 48);
		LongToBigEndian(H8, @out, outOff + 56, digestLength - 56);
		Reset();
		return digestLength;
	}

	/// <summary>reset the chaining variables</summary>
	public override void Reset() {
		base.Reset();
		/*
		 * initial hash values use the iv generation algorithm for t.
		 */
		H1 = H1t;
		H2 = H2t;
		H3 = H3t;
		H4 = H4t;
		H5 = H5t;
		H6 = H6t;
		H7 = H7t;
		H8 = H8t;
	}

	private void TIvGenerate(int bitLength) {
		H1 = 0x6a09e667f3bcc908L ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H2 = unchecked((long)0xbb67ae8584caa73bUL) ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H3 = 0x3c6ef372fe94f82bL ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H4 = unchecked((long)0xa54ff53a5f1d36f1UL) ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H5 = 0x510e527fade682d1L ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H6 = unchecked((long)0x9b05688c2b3e6c1fUL) ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H7 = 0x1f83d9abfb41bd6bL ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		H8 = 0x5be0cd19137e2179L ^ unchecked((long)0xa5a5a5a5a5a5a5a5UL);
		Update(unchecked((byte)(0x53)));
		Update(unchecked((byte)(0x48)));
		Update(unchecked((byte)(0x41)));
		Update(unchecked((byte)(0x2D)));
		Update(unchecked((byte)(0x35)));
		Update(unchecked((byte)(0x31)));
		Update(unchecked((byte)(0x32)));
		Update(unchecked((byte)(0x2F)));
		if (bitLength > 100) {
			Update((byte)(bitLength / 100 + 0x30));
			bitLength = bitLength % 100;
			Update((byte)(bitLength / 10 + 0x30));
			bitLength = bitLength % 10;
			Update((byte)(bitLength + 0x30));
		}
		else if (bitLength > 10) {
			Update((byte)(bitLength / 10 + 0x30));
			bitLength = bitLength % 10;
			Update((byte)(bitLength + 0x30));
		}
		else {
			Update((byte)(bitLength + 0x30));
		}
		Finish();
		H1t = H1;
		H2t = H2;
		H3t = H3;
		H4t = H4;
		H5t = H5;
		H6t = H6;
		H7t = H7;
		H8t = H8;
	}

	private static void LongToBigEndian(long n, byte[] bs, int off, int max) {
		if (max > 0) {
			IntToBigEndian((int)(n >>> 32), bs, off, max);
			if (max > 4) {
				IntToBigEndian((int)(n & 0xffffffffL), bs, off + 4, max - 4);
			}
		}
	}

	private static void IntToBigEndian(int n, byte[] bs, int off, int max) {
		int num = JavaMath.Min(4, max);
		while (--num >= 0) {
			int shift = 8 * (3 - num);
			bs[off + num] = (byte)(n >>> shift);
		}
	}

	public override IMemoable Copy() {
		return new Sha512tDigest(this);
	}

	public override void Reset(IMemoable other) {
		Sha512tDigest t = (Sha512tDigest)other;
		if (this.digestLength != t.digestLength) {
			throw new MemoableResetException("digestLength inappropriate in other");
		}
		base.CopyIn(t);
		this.H1t = t.H1t;
		this.H2t = t.H2t;
		this.H3t = t.H3t;
		this.H4t = t.H4t;
		this.H5t = t.H5t;
		this.H6t = t.H6t;
		this.H7t = t.H7t;
		this.H8t = t.H8t;
	}

	public override byte[] EncodedState {
		get {
			int baseSize = EncodedStateSize;
			byte[] encoded = new byte[baseSize + 4 + 1];
			PopulateState(encoded);
			Pack.IntToBigEndian(digestLength * 8, encoded, baseSize);
			encoded[encoded.Length - 1] = (byte)purpose.Code;
			return encoded;
		}
	}

	protected override ICryptoServiceProperties CryptoServiceProperties() {
		return Utils.GetDefaultProperties(this, this.GetDigestSize() * 8, purpose);
	}
}
