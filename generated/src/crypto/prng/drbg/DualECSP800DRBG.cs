namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;

/// <summary>A SP800-90A Dual EC DRBG.</summary>
/// <remarks>
/// Deprecated. Dual_EC_DRBG was withdrawn from SP 800-90A in Revision 1 (2015) and is not an
/// approved DRBG; use <see cref="HashSP800Drbg"/>, <see cref="HMacSP800Drbg"/> or <see cref="CtrSP800Drbg"/>. It will
/// be removed in a future release.
/// </remarks>
public partial class DualEcsp800drbg : ISP80090Drbg {
	/*
	 * Default P, Q values for each curve
	 */
	private static readonly BigInteger p256_Px = new BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16);

	private static readonly BigInteger p256_Py = new BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16);

	private static readonly BigInteger p256_Qx = new BigInteger("c97445f45cdef9f0d3e05e1e585fc297235b82b5be8ff3efca67c59852018192", 16);

	private static readonly BigInteger p256_Qy = new BigInteger("b28ef557ba31dfcbdd21ac46e2a91e3c304f44cb87058ada2cb815151e610046", 16);

	private static readonly BigInteger p384_Px = new BigInteger("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16);

	private static readonly BigInteger p384_Py = new BigInteger("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16);

	private static readonly BigInteger p384_Qx = new BigInteger("8e722de3125bddb05580164bfe20b8b432216a62926c57502ceede31c47816edd1e89769124179d0b695106428815065", 16);

	private static readonly BigInteger p384_Qy = new BigInteger("023b1660dd701d0839fd45eec36f9ee7b32e13b315dc02610aa1b636e346df671f790f84c5e09b05674dbb7e45c803dd", 16);

	private static readonly BigInteger p521_Px = new BigInteger("c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", 16);

	private static readonly BigInteger p521_Py = new BigInteger("11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650", 16);

	private static readonly BigInteger p521_Qx = new BigInteger("1b9fa3e518d683c6b65763694ac8efbaec6fab44f2276171a42726507dd08add4c3b3f4c1ebc5b1222ddba077f722943b24c3edfa0f85fe24d0c8c01591f0be6f63", 16);

	private static readonly BigInteger p521_Qy = new BigInteger("1f3bdba585295d9a1110d1df1f9430ef8442c5018976ff3437ef91b81dc0b8132c8d5c39c32d0e004a3092b7d327c0e7a4d26d2c7b69b58f9066652911e457779de", 16);

	private static readonly DualECPoints[] nistPoints = new DualECPoints[] { CreateDualECPoints("P-256", 128, p256_Px, p256_Py, p256_Qx, p256_Qy, 1), CreateDualECPoints("P-384", 192, p384_Px, p384_Py, p384_Qx, p384_Qy, 1), CreateDualECPoints("P-521", 256, p521_Px, p521_Py, p521_Qx, p521_Qy, 1) };

	private static DualECPoints CreateDualECPoints(string curveName, int securityStrength, BigInteger Px, BigInteger Py, BigInteger Qx, BigInteger Qy, int cofactor) {
		AbstractFpCurve c = (AbstractFpCurve)CustomNamedCurves.GetByNameLazy(curveName).Curve;
		return new DualECPoints(securityStrength, c.CreatePoint(Px, Py), c.CreatePoint(Qx, Qy), cofactor);
	}

	private const long RESEED_MAX = 1L << (32 - 1);

	private const int MAX_ADDITIONAL_INPUT = 1 << (13 - 1);

	private const int MAX_ENTROPY_LENGTH = 1 << (13 - 1);

	private const int MAX_PERSONALIZATION_STRING = 1 << (13 - 1);

	private IDigest _digest;

	private long _reseedCounter;

	private IEntropySource _entropySource;

	private int _securityStrength;

	private int _seedlen;

	private int _outlen;

	private ECPoint _P;

	private ECPoint _Q;

	private byte[] _s;

	private int _sLength;

	private IECMultiplier _fixedPointMultiplier = new FixedPointCombMultiplier();

	/// <summary>Construct a SP800-90A Dual EC DRBG.</summary>
	/// <param name="digest">source digest to use with the DRB stream.</param>
	/// <param name="securityStrength">security strength required (in bits)</param>
	/// <param name="entropySource">source of entropy to use for seeding/reseeding.</param>
	/// <param name="personalizationString">personalization string to distinguish this DRBG (may be null).</param>
	/// <param name="nonce">nonce to further distinguish this DRBG (may be null).</param>
	/// <remarks>Minimum entropy requirement is the security strength requested.</remarks>
	public DualEcsp800drbg(IDigest digest, int securityStrength, IEntropySource entropySource, byte[] personalizationString, byte[] nonce) : this(nistPoints, digest, securityStrength, entropySource, personalizationString, nonce) {
	}

	/// <summary>Construct a SP800-90A Dual EC DRBG.</summary>
	/// <param name="pointSet">an array of points to choose from, in order of increasing security strength</param>
	/// <param name="digest">source digest to use with the DRB stream.</param>
	/// <param name="securityStrength">security strength required (in bits)</param>
	/// <param name="entropySource">source of entropy to use for seeding/reseeding.</param>
	/// <param name="personalizationString">personalization string to distinguish this DRBG (may be null).</param>
	/// <param name="nonce">nonce to further distinguish this DRBG (may be null).</param>
	/// <remarks>Minimum entropy requirement is the security strength requested.</remarks>
	public DualEcsp800drbg(DualECPoints[] pointSet, IDigest digest, int securityStrength, IEntropySource entropySource, byte[] personalizationString, byte[] nonce) {
		_digest = digest;
		_entropySource = entropySource;
		_securityStrength = securityStrength;
		if (Utils.IsTooLarge(personalizationString, MAX_PERSONALIZATION_STRING / 8)) {
			throw new System.ArgumentException("Personalization string too large");
		}
		if (entropySource.EntropySize < securityStrength || entropySource.EntropySize > MAX_ENTROPY_LENGTH) {
			throw new System.ArgumentException("EntropySource must provide between " + securityStrength + " and " + MAX_ENTROPY_LENGTH + " bits");
		}
		byte[] entropy = GetEntropy();
		byte[] seedMaterial = Arrays.Concatenate(entropy, nonce, personalizationString);
		for (int i = 0; i != pointSet.Length; i++) {
			if (securityStrength <= pointSet[i].SecurityStrength) {
				if (Utils.GetMaxSecurityStrength(digest) < pointSet[i].SecurityStrength) {
					throw new System.ArgumentException("Requested security strength is not supported by digest");
				}
				_seedlen = pointSet[i].SeedLen;
				_outlen = pointSet[i].MaxOutlen / 8;
				_P = pointSet[i].P;
				_Q = pointSet[i].Q;
				break;
			}
		}
		if (_P == null) {
			throw new System.ArgumentException("security strength cannot be greater than 256 bits");
		}
		_s = Utils.Hash_df(_digest, seedMaterial, _seedlen);
		_sLength = _s.Length;
		_reseedCounter = 0;
	}

	/// <summary>Return the block size (in bits) of the DRBG.</summary>
	/// <returns>the number of bits produced on each internal round of the DRBG.</returns>
	public virtual int BlockSize {
		get {
			return _outlen * 8;
		}
	}

	/// <summary>Populate a passed in array with random data.</summary>
	/// <param name="output">output array for generated bits.</param>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	/// <param name="predictionResistant">true if a reseed should be forced, false otherwise.</param>
	/// <returns>number of bits generated, -1 if a reseed required.</returns>
	public virtual int Generate(byte[] output, int outputOff, int outputLen, byte[] additionalInput, bool predictionResistant) {
		Arrays.ValidateSegment(output, outputOff, outputLen);
		if (outputOff == 0 && outputLen == output.Length) {
			return Generate(output, additionalInput, predictionResistant);
		}
		byte[] part = new byte[outputLen];
		int made = Generate(part, additionalInput, predictionResistant);
		if (made >= 0) {
			part.CopyTo(output, outputOff);
		}
		Arrays.Clear(part);
		return made;
	}

	public virtual int Generate(byte[] output, byte[] additionalInput, bool predictionResistant) {
		System.ArgumentNullException.ThrowIfNull(output);
		int numberOfBits = output.Length * 8;
		int m = output.Length / _outlen;
		if (Utils.IsTooLarge(additionalInput, MAX_ADDITIONAL_INPUT / 8)) {
			throw new System.ArgumentException("Additional input too large");
		}
		if (_reseedCounter + m > RESEED_MAX) {
			return -1;
		}
		if (predictionResistant) {
			Reseed(additionalInput);
			additionalInput = null;
		}
		BigInteger s;
		if (additionalInput != null) {
			// Note: we ignore the use of pad8 on the additional input as we mandate byte arrays for it.
			additionalInput = Utils.Hash_df(_digest, additionalInput, _seedlen);
			s = new BigInteger(1, Xor(_s, additionalInput));
		}
		else {
			s = new BigInteger(1, _s);
		}
		// make sure we start with a clean output array.
		Arrays.Fill(output, unchecked((byte)(0)));
		int outOffset = 0;
		for (int i = 0; i < m; i++) {
			s = GetScalarMultipleXCoord(_P, s);
			byte[] r = GetScalarMultipleXCoord(_Q, s).ToByteArray();
			if (r.Length >= _outlen) {
				JavaSystem.Arraycopy(r, r.Length - _outlen, output, outOffset, _outlen);
			}
			else {
				JavaSystem.Arraycopy(r, 0, output, outOffset + (_outlen - r.Length), r.Length);
			}
			outOffset += _outlen;
			_reseedCounter++;
		}
		if (outOffset < output.Length) {
			s = GetScalarMultipleXCoord(_P, s);
			byte[] r = GetScalarMultipleXCoord(_Q, s).ToByteArray();
			int required = output.Length - outOffset;
			if (r.Length >= _outlen) {
				JavaSystem.Arraycopy(r, r.Length - _outlen, output, outOffset, required);
			}
			else {
				int outPos = _outlen - r.Length;
				if (outPos < required) {
					JavaSystem.Arraycopy(r, 0, output, outOffset + outPos, required - outPos);
				}
			}
			_reseedCounter++;
		}
		// Need to preserve length of S as unsigned int.
		_s = BigIntegers.AsUnsignedByteArray(_sLength, GetScalarMultipleXCoord(_P, s));
		return numberOfBits;
	}

	/// <summary>Reseed the DRBG.</summary>
	/// <param name="additionalInput">additional input to be added to the DRBG in this step.</param>
	public virtual void Reseed(byte[] additionalInput) {
		if (Utils.IsTooLarge(additionalInput, MAX_ADDITIONAL_INPUT / 8)) {
			throw new System.ArgumentException("Additional input string too large");
		}
		byte[] entropy = GetEntropy();
		byte[] seedMaterial = Arrays.Concatenate(Pad8(_s, _seedlen), entropy, additionalInput);
		_s = Utils.Hash_df(_digest, seedMaterial, _seedlen);
		_reseedCounter = 0;
	}

	private byte[] GetEntropy() {
		byte[] entropy = _entropySource.GetEntropy();
		if (entropy.Length < (_securityStrength + 7) / 8) {
			throw new System.InvalidOperationException("Insufficient entropy provided by entropy source");
		}
		return entropy;
	}

	private byte[] Xor(byte[] a, byte[] b) {
		if (b == null) {
			return a;
		}
		byte[] rv = new byte[a.Length];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = (byte)((sbyte)a[i] ^ (sbyte)b[i]);
		}
		return rv;
	}

	// Note: works in place
	private byte[] Pad8(byte[] s, int seedlen) {
		if (seedlen % 8 == 0) {
			return s;
		}
		int shift = 8 - (seedlen % 8);
		int carry = 0;
		for (int i = s.Length - 1; i >= 0; i--) {
			int b = s[i] & 0xff;
			s[i] = (byte)((b << shift) | (carry >> (8 - shift)));
			carry = b;
		}
		return s;
	}

	private BigInteger GetScalarMultipleXCoord(ECPoint p, BigInteger s) {
		return _fixedPointMultiplier.Multiply(p, s).Normalize().AffineXCoord.ToBigInteger();
	}
}
