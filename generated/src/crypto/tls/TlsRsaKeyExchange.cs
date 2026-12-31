namespace Org.BouncyCastle.Crypto.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public abstract partial class TlsRsaKeyExchange {
	public const int PreMasterSecretLength = 48;

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private TlsRsaKeyExchange() {
	}

	public static byte[] DecryptPreMasterSecret(byte[] @in, int inOff, int inLen, RsaKeyParameters privateKey, int protocolVersion, SecureRandom secureRandom) {
		if (@in == null || inLen < 1 || inLen > GetInputLimit(privateKey) || inOff < 0 || inOff > @in.Length - inLen) {
			throw new System.ArgumentException("input not a valid EncryptedPreMasterSecret");
		}
		if (!privateKey.IsPrivate) {
			throw new System.ArgumentException("'privateKey' must be an RSA private key");
		}
		BigInteger modulus = privateKey.Modulus;
		int bitLength = modulus.BitLength();
		if (bitLength < 512) {
			throw new System.ArgumentException("'privateKey' must be at least 512 bits");
		}
		int bitsOfSecurity = ConstraintUtils.BitsOfSecurityFor(modulus);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("RSA", bitsOfSecurity, privateKey, CryptoServicePurpose.Decryption));
		if ((protocolVersion & 0xFFFF) != protocolVersion) {
			throw new System.ArgumentException("'protocolVersion' must be a 16 bit value");
		}
		secureRandom = CryptoServicesRegistrar.GetSecureRandom(secureRandom);
		/*
		 * Generate random bytes we can use as a Pre-Master-Secret if the decrypted value is invalid.
		 */
		byte[] result = new byte[PreMasterSecretLength];
		secureRandom.NextBytes(result);
		try {
			BigInteger input = ConvertInput(modulus, @in, inOff, inLen);
			byte[] encoding = RsaBlinded(privateKey, input, secureRandom);
			int pkcs1Length = (bitLength - 1) / 8;
			int plainTextOffset = encoding.Length - PreMasterSecretLength;
			int badEncodingMask = CheckPkcs1Encoding2(encoding, pkcs1Length, PreMasterSecretLength);
			int badVersionMask = -((Pack.BigEndianToShort(encoding, plainTextOffset) ^ protocolVersion) & 0xFFFF) >> 31;
			int fallbackMask = badEncodingMask | badVersionMask;
			for (int i = 0; i < PreMasterSecretLength; ++i) {
				result[i] = (byte)(((sbyte)result[i] & fallbackMask) | ((sbyte)encoding[plainTextOffset + i] & ~fallbackMask));
			}
			Arrays.Fill(encoding, unchecked((byte)(0)));
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			/*
			 * Decryption should never throw an exception; return a random value instead.
			 *
			 * In any case, a TLS server MUST NOT generate an alert if processing an RSA-encrypted premaster
			 * secret message fails, or the version number is not as expected. Instead, it MUST continue the
			 * handshake with a randomly generated premaster secret.
			 */
		}
		return result;
	}

	public static int GetInputLimit(RsaKeyParameters privateKey) {
		return (privateKey.Modulus.BitLength() + 7) / 8;
	}

	private static int CaddTo(int len, int cond, byte[] x, byte[] z) {
		//        assert cond == 0 || cond == -1;
		int mask = cond & 0xFF;
		int c = 0;
		for (int i = len - 1; i >= 0; --i) {
			c += (z[i] & 0xFF) + ((sbyte)x[i] & mask);
			z[i] = (byte)c;
			c >>>= 8;
		}
		return c;
	}

	/// <summary>
	/// Check the argument is a valid encoding with type 2 of a plaintext with the given length. Returns 0 if
	/// valid, or -1 if invalid.
	/// </summary>
	private static int CheckPkcs1Encoding2(byte[] buf, int pkcs1Length, int plaintextLength) {
		// The header should be at least 10 bytes
		int errorSign = pkcs1Length - plaintextLength - 10;
		int firstPadPos = buf.Length - pkcs1Length;
		int lastPadPos = buf.Length - 1 - plaintextLength;
		// Any leading bytes should be zero
		for (int i = 0; i < firstPadPos; ++i) {
			errorSign |= -(buf[i] & 0xFF);
		}
		// The first byte should be 0x02
		errorSign |= -((buf[firstPadPos] & 0xFF) ^ 0x02);
		// All pad bytes before the last one should be non-zero
		for (int i = firstPadPos + 1; i < lastPadPos; ++i) {
			errorSign |= (buf[i] & 0xFF) - 1;
		}
		// Last pad byte should be zero
		errorSign |= -(buf[lastPadPos] & 0xFF);
		return errorSign >> 31;
	}

	private static BigInteger ConvertInput(BigInteger modulus, byte[] @in, int inOff, int inLen) {
		BigInteger result = BigIntegers.FromUnsignedByteArray(@in, inOff, inLen);
		if (result.CompareTo(modulus) < 0) {
			return result;
		}
		throw new DataLengthException("input too large for RSA cipher.");
	}

	private static BigInteger Rsa(RsaKeyParameters privateKey, BigInteger input) {
		return input.ModPow(privateKey.Exponent, privateKey.Modulus);
	}

	private static byte[] RsaBlinded(RsaKeyParameters privateKey, BigInteger input, SecureRandom secureRandom) {
		BigInteger modulus = privateKey.Modulus;
		int resultSize = modulus.BitLength() / 8 + 1;
		if (privateKey is RsaPrivateCrtKeyParameters) {
			RsaPrivateCrtKeyParameters crtKey = (RsaPrivateCrtKeyParameters)privateKey;
			BigInteger e = crtKey.PublicExponent;
			if (e != null) {
				BigInteger r = BigIntegers.CreateRandomInRange(ONE, modulus.Subtract(ONE), secureRandom);
				BigInteger blind = r.ModPow(e, modulus);
				BigInteger unblind = BigIntegers.ModOddInverse(modulus, r);
				BigInteger blindedInput = blind.Multiply(input).Mod(modulus);
				BigInteger blindedResult = RsaCrt(crtKey, blindedInput);
				BigInteger offsetResult = unblind.Add(ONE).Multiply(blindedResult).Mod(modulus);
				/*
				 * BigInteger conversion time is not constant, but is only done for blinded or public values.
				 */
				byte[] blindedResultBytes = ToBytes(blindedResult, resultSize);
				byte[] modulusBytes = ToBytes(modulus, resultSize);
				byte[] resultBytes = ToBytes(offsetResult, resultSize);
				/*
				 * A final modular subtraction is done without timing dependencies on the final result.
				 */
				int carry = SubFrom(resultSize, blindedResultBytes, resultBytes);
				CaddTo(resultSize, carry, modulusBytes, resultBytes);
				return resultBytes;
			}
		}
		return ToBytes(Rsa(privateKey, input), resultSize);
	}

	private static BigInteger RsaCrt(RsaPrivateCrtKeyParameters crtKey, BigInteger input) {
		//
		// we have the extra factors, use the Chinese Remainder Theorem - the author
		// wishes to express his thanks to Dirk Bonekaemper at rtsffm.com for
		// advice regarding the expression of this.
		//
		BigInteger e = crtKey.PublicExponent;
		//        assert e != null;
		BigInteger p = crtKey.P;
		BigInteger q = crtKey.Q;
		BigInteger dP = crtKey.DP;
		BigInteger dQ = crtKey.DQ;
		BigInteger qInv = crtKey.QInv;
		BigInteger mP;
		BigInteger mQ;
		BigInteger h;
		BigInteger m;
		// mP = ((input mod p) ^ dP)) mod p
		mP = (input.Remainder(p)).ModPow(dP, p);
		// mQ = ((input mod q) ^ dQ)) mod q
		mQ = (input.Remainder(q)).ModPow(dQ, q);
		// h = qInv * (mP - mQ) mod p
		h = mP.Subtract(mQ);
		h = h.Multiply(qInv);
		h = h.Mod(p);
		// mod (in Java) returns the positive residual
		// m = h * q + mQ
		m = h.Multiply(q).Add(mQ);
		// defence against Arjen Lenstra's CRT attack
		BigInteger check = m.ModPow(e, crtKey.Modulus);
		if (!check.Equals(input)) {
			throw new System.InvalidOperationException("RSA engine faulty decryption/signing detected");
		}
		return m;
	}

	private static int SubFrom(int len, byte[] x, byte[] z) {
		int c = 0;
		for (int i = len - 1; i >= 0; --i) {
			c += (z[i] & 0xFF) - (x[i] & 0xFF);
			z[i] = (byte)c;
			c >>= 8;
		}
		return c;
	}

	private static byte[] ToBytes(BigInteger output, int fixedSize) {
		byte[] bytes = output.ToByteArray();
		byte[] result = new byte[fixedSize];
		JavaSystem.Arraycopy(bytes, 0, result, result.Length - bytes.Length, bytes.Length);
		return result;
	}
}
