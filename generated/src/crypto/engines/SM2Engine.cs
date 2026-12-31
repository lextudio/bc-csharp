namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// SM2 public key encryption engine - based on https://tools.ietf.org/html/draft-shen-sm2-ecdsa-02.
/// </summary>
public partial class SM2Engine {
	public partial class Mode : Org.BouncyCastle.Sharpen.Enum {
		public static readonly Mode C1c2c3 = (Mode)new Mode().Init("C1C2C3", 0);

		public static readonly Mode C1c3c2 = (Mode)new Mode().Init("C1C3C2", 1);

		private static readonly Mode[] values_ = { C1c2c3, C1c3c2 };

		public static Mode[] Values() {
			return (Mode[])values_.Clone();
		}

		public static Mode ValueOf(string name) {
			return (Mode)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(Mode), name);
		}
	}

	private readonly IDigest digest;

	private readonly SM2Engine.Mode mode;

	private bool forEncryption;

	private ECKeyParameters ecKey;

	private ECDomainParameters ecParams;

	private int curveLength;

	private SecureRandom random;

	public SM2Engine() : this(new SM3Digest()) {
	}

	public SM2Engine(SM2Engine.Mode mode) : this(new SM3Digest(), mode) {
	}

	public SM2Engine(IDigest digest) : this(digest, SM2Engine.Mode.C1c2c3) {
	}

	public SM2Engine(IDigest digest, SM2Engine.Mode mode) {
		if (mode == null) {
			throw new System.ArgumentException("mode cannot be NULL");
		}
		this.digest = digest;
		this.mode = mode;
	}

	public virtual void Init(bool forEncryption, ICipherParameters param) {
		this.forEncryption = forEncryption;
		SecureRandom providedRandom = null;
		if (param is ParametersWithRandom) {
			ParametersWithRandom withRandom = (ParametersWithRandom)param;
			providedRandom = withRandom.Random;
			param = withRandom.Parameters;
		}
		ecKey = (ECKeyParameters)param;
		ecParams = ecKey.Parameters;
		if (forEncryption) {
			random = CryptoServicesRegistrar.GetSecureRandom(providedRandom);
			ECPoint s = ((ECPublicKeyParameters)ecKey).Q.Multiply(ecParams.H);
			if (s.IsInfinity) {
				throw new System.ArgumentException("invalid key: [h]Q at infinity");
			}
		}
		else {
			random = null;
		}
		curveLength = ecParams.Curve.FieldElementEncodingLength;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("SM2", ConstraintUtils.BitsOfSecurityFor(ecParams.Curve), ecKey, Utils.GetPurpose(forEncryption)));
	}

	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if ((inOff + inLen) > @in.Length || inLen == 0) {
			throw new DataLengthException("input buffer too short");
		}
		if (forEncryption) {
			return Encrypt(@in, inOff, inLen);
		}
		else {
			return Decrypt(@in, inOff, inLen);
		}
	}

	public virtual int GetOutputSize(int inputLen) {
		return (1 + 2 * curveLength) + inputLen + digest.GetDigestSize();
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}

	private byte[] Encrypt(byte[] @in, int inOff, int inLen) {
		byte[] c2 = new byte[inLen];
		JavaSystem.Arraycopy(@in, inOff, c2, 0, c2.Length);
		IECMultiplier multiplier = CreateBasePointMultiplier();
		BigInteger k;
		ECPoint kPB;
		do {
			k = NextK();
			// k is a secret ephemeral: constant-time multiplier
			kPB = ECAlgorithms.MultiplySecret(((ECPublicKeyParameters)ecKey).Q, k, ecParams.N).Normalize();
			Kdf(digest, kPB, c2);
		} while (NotEncrypted(c2, @in, inOff));
		ECPoint c1P = multiplier.Multiply(ecParams.G, k).Normalize();
		byte[] c1 = c1P.GetEncoded(false);
		byte[] c3 = new byte[digest.GetDigestSize()];
		AddFieldElement(digest, kPB.AffineXCoord);
		digest.BlockUpdate(@in, inOff, inLen);
		AddFieldElement(digest, kPB.AffineYCoord);
		digest.DoFinal(c3, 0);
		switch (mode.Ordinal()) {
		case 1 /* C1C3C2 */:
			return Arrays.Concatenate(c1, c3, c2);
		default:
			return Arrays.Concatenate(c1, c2, c3);
		}
	}

	private byte[] Decrypt(byte[] @in, int inOff, int inLen) {
		// The SM2 ciphertext is C1 (an encoded point, curveLength*2+1 bytes) || C3 (a digest) || C2;
		// reject an input too short to hold C1 and C3 rather than over-read C1 (AIOOBE) or underflow the
		// C2 length (NegativeArraySizeException) past the declared throws InvalidCipherTextException.
		int c1Len = curveLength * 2 + 1;
		if (inLen < c1Len + digest.GetDigestSize()) {
			throw new InvalidCipherTextException("data too short");
		}
		byte[] c1 = new byte[c1Len];
		JavaSystem.Arraycopy(@in, inOff, c1, 0, c1.Length);
		ECPoint c1P = ecParams.Curve.DecodePoint(c1);
		ECPoint s = c1P.Multiply(ecParams.H);
		if (s.IsInfinity) {
			throw new InvalidCipherTextException("[h]C1 at infinity");
		}
		// C1 comes from the ciphertext and d is the private key: constant-time multiplier
		c1P = ECAlgorithms.MultiplySecret(c1P, ((ECPrivateKeyParameters)ecKey).D, ecParams.N).Normalize();
		int digestSize = this.digest.GetDigestSize();
		byte[] c2 = new byte[inLen - c1.Length - digestSize];
		if (mode == SM2Engine.Mode.C1c3c2) {
			JavaSystem.Arraycopy(@in, inOff + c1.Length + digestSize, c2, 0, c2.Length);
		}
		else {
			JavaSystem.Arraycopy(@in, inOff + c1.Length, c2, 0, c2.Length);
		}
		Kdf(digest, c1P, c2);
		byte[] c3 = new byte[digest.GetDigestSize()];
		AddFieldElement(digest, c1P.AffineXCoord);
		digest.BlockUpdate(c2, 0, c2.Length);
		AddFieldElement(digest, c1P.AffineYCoord);
		digest.DoFinal(c3, 0);
		int check = 0;
		if (mode == SM2Engine.Mode.C1c3c2) {
			for (int i = 0; i != c3.Length; i++) {
				check |= (sbyte)c3[i] ^ (sbyte)@in[inOff + c1.Length + i];
			}
		}
		else {
			for (int i = 0; i != c3.Length; i++) {
				check |= (sbyte)c3[i] ^ (sbyte)@in[inOff + c1.Length + c2.Length + i];
			}
		}
		Arrays.Fill(c1, unchecked((byte)(0)));
		Arrays.Fill(c3, unchecked((byte)(0)));
		if (check != 0) {
			Arrays.Fill(c2, unchecked((byte)(0)));
			throw new InvalidCipherTextException("invalid cipher text");
		}
		return c2;
	}

	private bool NotEncrypted(byte[] encData, byte[] @in, int inOff) {
		for (int i = 0; i != encData.Length; i++) {
			if (encData[i] != @in[inOff + i]) {
				return false;
			}
		}
		return true;
	}

	private void Kdf(IDigest digest, ECPoint c1, byte[] encData) {
		int digestSize = digest.GetDigestSize();
		byte[] buf = new byte[JavaMath.Max(4, digestSize)];
		int off = 0;
		IMemoable memo = null;
		IMemoable copy = null;
		if (digest is IMemoable) {
			AddFieldElement(digest, c1.AffineXCoord);
			AddFieldElement(digest, c1.AffineYCoord);
			memo = (IMemoable)digest;
			copy = memo.Copy();
		}
		int ct = 0;
		while (off < encData.Length) {
			if (memo != null) {
				memo.Reset(copy);
			}
			else {
				AddFieldElement(digest, c1.AffineXCoord);
				AddFieldElement(digest, c1.AffineYCoord);
			}
			Pack.IntToBigEndian(++ct, buf, 0);
			digest.BlockUpdate(buf, 0, 4);
			digest.DoFinal(buf, 0);
			int xorLen = JavaMath.Min(digestSize, encData.Length - off);
			Bytes.XorTo(xorLen, buf, 0, encData, off);
			off += xorLen;
		}
	}

	private BigInteger NextK() {
		int qBitLength = ecParams.N.BitLength();
		BigInteger k;
		do {
			k = BigIntegers.CreateRandomBigInteger(qBitLength, random);
		} while (k.Equals(BigIntegers.Zero) || k.CompareTo(ecParams.N) >= 0);
		return k;
	}

	private void AddFieldElement(IDigest digest, ECFieldElement v) {
		byte[] p = v.Encoded;
		digest.BlockUpdate(p, 0, p.Length);
	}
}
