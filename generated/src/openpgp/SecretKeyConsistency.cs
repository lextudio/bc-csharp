namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaPublicBcpgKey = Org.BouncyCastle.Bcpg.DsaPublicBcpgKey;
using DsaSecretBcpgKey = Org.BouncyCastle.Bcpg.DsaSecretBcpgKey;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicBcpgKey = Org.BouncyCastle.Bcpg.ECPublicBcpgKey;
using ECSecretBcpgKey = Org.BouncyCastle.Bcpg.ECSecretBcpgKey;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using EdSecretBcpgKey = Org.BouncyCastle.Bcpg.EdSecretBcpgKey;
using ElGamalPublicBcpgKey = Org.BouncyCastle.Bcpg.ElGamalPublicBcpgKey;
using ElGamalSecretBcpgKey = Org.BouncyCastle.Bcpg.ElGamalSecretBcpgKey;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MLDsaCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLDsaCompositePublicBcpgKey;
using MLDsaCompositeSecretBcpgKey = Org.BouncyCastle.Bcpg.MLDsaCompositeSecretBcpgKey;
using MLKemCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositePublicBcpgKey;
using MLKemCompositeSecretBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositeSecretBcpgKey;
using OctetArrayBcpgKey = Org.BouncyCastle.Bcpg.OctetArrayBcpgKey;
using Properties = Org.BouncyCastle.Utilities.Properties;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;
using RsaSecretBcpgKey = Org.BouncyCastle.Bcpg.RsaSecretBcpgKey;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;
using X448 = Org.BouncyCastle.Math.EC.Rfc7748.X448;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/*
 * Checks that a decrypted secret key belongs to the public key stored beside it.
 * <p>
 * The public key fields of a Secret-Key packet are covered by neither the encryption nor the
 * checksum of a key protected with S2K usage 254 or 255 (or not protected at all), so someone able
 * to modify the stored key can replace them, and the key still unlocks. The secret would then be
 * used with parameters it was never generated for, which can leak it (RFC 9580 sec. 13.7; Bruseghini,
 * Paterson and Huigens, "Victory by KO", CCS 2022). AEAD protection (usage 253) authenticates the
 * public key, so such keys do not need this check.
 * <p>
 * For a composite key only the traditional half is checked: the ML-DSA and ML-KEM halves are
 * stored as seeds and the operations expand them, never reading the stored public half.
 */
internal partial class SecretKeyConsistency {
	private SecretKeyConsistency() {
	}

	/*
	 * Throw a PGPException if the secret key material does not match the public key packet.
	 *
	 * @param pubPk the public key packet stored with the secret key.
	 * @param secKey the decrypted secret key material.
	 * @throws PGPException if they do not match.
	 */
	internal static void Check(PublicKeyPacket pubPk, IBcpgKey secKey) {
		CheckSize(pubPk);
		bool consistent;
		try {
			consistent = IsConsistent(pubPk, secKey);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// a malformed public key (an unknown curve, an invalid point) cannot match either
			consistent = false;
		}
		if (!consistent) {
			throw new PgpException("secret key does not match its public key");
		}
	}

	/*
	 * The check exponentiates modulo the stored p, which a modified key file controls and an MPI lets
	 * run to 65535 bits, so p is held to the bound core applies to the same public keys
	 * ({@link Properties#DH_MAX_SIZE}, {@link Properties#DSA_MAX_SIZE}); a DSA q must be shorter than
	 * p, as it divides p - 1, before it is exponentiated with or tested for primality.
	 */
	private static void CheckSize(PublicKeyPacket pubPk) {
		switch (((int)pubPk.Algorithm)) {
		case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
		case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
			if (((ElGamalPublicBcpgKey)pubPk.Key).P.BitLength() > Properties.AsInteger(Properties.DHMaxSize, 16384)) {
				throw new PgpException("ElGamal modulus out of range");
			}
			break;
		case IPublicKeyAlgorithmTags.DSA:
			{
				DsaPublicBcpgKey dsaPub = (DsaPublicBcpgKey)pubPk.Key;
				if (dsaPub.P.BitLength() > Properties.AsInteger(Properties.DsaMaxSize, 16384)) {
					throw new PgpException("DSA modulus out of range");
				}
				if (dsaPub.Q.BitLength() >= dsaPub.P.BitLength()) {
					throw new PgpException("DSA subgroup order out of range");
				}
				break;
			}
		default:
			break;
		}
	}

	/*
	 * Return true if keys of this algorithm are checked, false if the check passes them unexamined.
	 *
	 * @param algorithm a public key algorithm tag.
	 * @return true if the algorithm is checked.
	 */
	internal static bool IsChecked(global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm) {
		int algorithm_ = ((int)algorithm);
		switch (algorithm_) {
		case IPublicKeyAlgorithmTags.RSA_ENCRYPT:
		case IPublicKeyAlgorithmTags.RSA_GENERAL:
		case IPublicKeyAlgorithmTags.RSA_SIGN:
		case IPublicKeyAlgorithmTags.DSA:
		case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
		case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
		case IPublicKeyAlgorithmTags.ECDH:
		case IPublicKeyAlgorithmTags.ECDSA:
		case IPublicKeyAlgorithmTags.EDDSA_LEGACY:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.X448:
		case IPublicKeyAlgorithmTags.Ed25519:
		case IPublicKeyAlgorithmTags.Ed448:
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
		case IPublicKeyAlgorithmTags.MLKEM768_X25519:
		case IPublicKeyAlgorithmTags.MLKEM1024_X448:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			return true;
		default:
			return false;
		}
	}

	private static bool IsConsistent(PublicKeyPacket pubPk, IBcpgKey secKey) {
		IBcpgKey pubKey = pubPk.Key;
		switch (((int)pubPk.Algorithm)) {
		case IPublicKeyAlgorithmTags.RSA_ENCRYPT:
		case IPublicKeyAlgorithmTags.RSA_GENERAL:
		case IPublicKeyAlgorithmTags.RSA_SIGN:
			return IsConsistentRsa((RsaPublicBcpgKey)pubKey, (RsaSecretBcpgKey)secKey);
		case IPublicKeyAlgorithmTags.DSA:
			return IsConsistentDsa((DsaPublicBcpgKey)pubKey, ((DsaSecretBcpgKey)secKey).X);
		case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
		case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
			{
				ElGamalPublicBcpgKey elPub = (ElGamalPublicBcpgKey)pubKey;
				BigInteger x = ((ElGamalSecretBcpgKey)secKey).X;
				// x may be at or above p: given l == bitLength(p) a generator draws any l-bit value (PKCS#3 sec. 7.1)
				return x.Signum() > 0 && x.BitLength() <= elPub.P.BitLength() && elPub.G.ModPow(x, elPub.P).Equals(elPub.Y);
			}
		case IPublicKeyAlgorithmTags.ECDH:
			{
				ECPublicBcpgKey ecPub = (ECPublicBcpgKey)pubKey;
				DerObjectIdentifier curveOID = ecPub.CurveOid;
				BigInteger x = ((ECSecretBcpgKey)secKey).X;
				// legacy X25519 and X448 store the native scalar byte reversed, the point prefixed with 0x40
				if (curveOID.Equals(CryptlibObjectIdentifiers.curvey25519) || curveOID.Equals(EdECObjectIdentifiers.id_X25519)) {
					byte[] k = Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(X25519.ScalarSize, x));
					byte[] r = new byte[X25519.PointSize];
					X25519.ScalarMultBase(k, 0, r, 0);
					Arrays.Clear(k);
					return Arrays.ConstantTimeAreEqual(Arrays.Prepend(r, unchecked((byte)(0x40))), EncodedPoint(ecPub));
				}
				if (curveOID.Equals(EdECObjectIdentifiers.id_X448)) {
					byte[] k = Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(X448.ScalarSize, x));
					byte[] r = new byte[X448.PointSize];
					X448.ScalarMultBase(k, 0, r, 0);
					Arrays.Clear(k);
					return Arrays.ConstantTimeAreEqual(Arrays.Prepend(r, unchecked((byte)(0x40))), EncodedPoint(ecPub));
				}
				return IsConsistentEC(ecPub, x);
			}
		case IPublicKeyAlgorithmTags.ECDSA:
			return IsConsistentEC((ECPublicBcpgKey)pubKey, ((ECSecretBcpgKey)secKey).X);
		case IPublicKeyAlgorithmTags.EDDSA_LEGACY:
			{
				ECPublicBcpgKey edPub = (ECPublicBcpgKey)pubKey;
				BigInteger x = ((EdSecretBcpgKey)secKey).X;
				byte[] pEnc = EncodedPoint(edPub);
				byte[] point = (pEnc.Length > 0 && pEnc[0] == 0x40) ? Arrays.CopyOfRange(pEnc, 1, pEnc.Length) : pEnc;
				if (edPub.CurveOid.Equals(EdECObjectIdentifiers.id_Ed448)) {
					return IsConsistentEd448(BigIntegers.AsUnsignedByteArray(Ed448.SecretKeySize, x), point);
				}
				return IsConsistentEd25519(BigIntegers.AsUnsignedByteArray(Ed25519.SecretKeySize, x), point);
			}
		case IPublicKeyAlgorithmTags.X25519:
			return IsConsistentX25519(((OctetArrayBcpgKey)secKey).GetKey(), ((OctetArrayBcpgKey)pubKey).GetKey());
		case IPublicKeyAlgorithmTags.X448:
			return IsConsistentX448(((OctetArrayBcpgKey)secKey).GetKey(), ((OctetArrayBcpgKey)pubKey).GetKey());
		case IPublicKeyAlgorithmTags.Ed25519:
			return IsConsistentEd25519(((OctetArrayBcpgKey)secKey).GetKey(), ((OctetArrayBcpgKey)pubKey).GetKey());
		case IPublicKeyAlgorithmTags.Ed448:
			return IsConsistentEd448(((OctetArrayBcpgKey)secKey).GetKey(), ((OctetArrayBcpgKey)pubKey).GetKey());
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			{
				byte[] sk = ((MLDsaCompositeSecretBcpgKey)secKey).GetEdDSASecretKey();
				return IsConsistentEd25519(sk, ((MLDsaCompositePublicBcpgKey)pubKey).GetEdDSAPublicKey());
			}
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			{
				byte[] sk = ((MLDsaCompositeSecretBcpgKey)secKey).GetEdDSASecretKey();
				return IsConsistentEd448(sk, ((MLDsaCompositePublicBcpgKey)pubKey).GetEdDSAPublicKey());
			}
		case IPublicKeyAlgorithmTags.MLKEM768_X25519:
			{
				byte[] sk = ((MLKemCompositeSecretBcpgKey)secKey).GetECDHSecretKey();
				return IsConsistentX25519(sk, ((MLKemCompositePublicBcpgKey)pubKey).GetECDHPublicKey());
			}
		case IPublicKeyAlgorithmTags.MLKEM1024_X448:
			{
				byte[] sk = ((MLKemCompositeSecretBcpgKey)secKey).GetECDHSecretKey();
				return IsConsistentX448(sk, ((MLKemCompositePublicBcpgKey)pubKey).GetECDHPublicKey());
			}
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			{
				// SK.seed || SK.prf || PK.seed || PK.root, the public key being PK.seed || PK.root
				byte[] sk = ((OctetArrayBcpgKey)secKey).GetKey();
				byte[] pk = ((OctetArrayBcpgKey)pubKey).GetKey();
				return sk.Length == 2 * pk.Length && Arrays.ConstantTimeAreEqual(pk, Arrays.CopyOfRange(sk, pk.Length, sk.Length));
			}
		default:
			return true;
		}
	}

	private static bool IsConsistentRsa(RsaPublicBcpgKey pub, RsaSecretBcpgKey sec) {
		BigInteger p = sec.PrimeP;
		BigInteger q = sec.PrimeQ;
		BigInteger e = pub.PublicExponent;
		// n = p * q, and e inverts the CRT exponents the private operation uses
		return pub.Modulus.Equals(p.Multiply(q)) && e.Multiply(sec.PrimeExponentP).Mod(p.Subtract(BigIntegers.One)).Equals(BigIntegers.One) && e.Multiply(sec.PrimeExponentQ).Mod(q.Subtract(BigIntegers.One)).Equals(BigIntegers.One);
	}

	private static bool IsConsistentDsa(DsaPublicBcpgKey pub, BigInteger x) {
		BigInteger p = pub.P;
		BigInteger q = pub.Q;
		BigInteger g = pub.G;
		// y = g^x fixes p and g; q must also be the prime order of g, as signing works modulo q
		return IsInRange(x, q) && g.CompareTo(BigIntegers.One) > 0 && g.CompareTo(p) < 0 && g.ModPow(q, p).Equals(BigIntegers.One) && q.IsProbablePrime(100) && g.ModPow(x, p).Equals(pub.Y);
	}

	private static bool IsConsistentEC(ECPublicBcpgKey pub, BigInteger d) {
		X9ECParameters x9 = ECNamedCurveTable.GetByOid(pub.CurveOid);
		if (x9 == null || !IsInRange(d, x9.N)) {
			return false;
		}
		ECPoint q = x9.Curve.DecodePoint(BigIntegers.AsUnsignedByteArray(pub.EncodedPoint));
		ECPoint computed = (new FixedPointCombMultiplier()).Multiply(x9.G, d);
		return computed.Equals(q);
	}

	private static bool IsConsistentX25519(byte[] sk, byte[] pk) {
		byte[] r = new byte[X25519.PointSize];
		X25519.ScalarMultBase(sk, 0, r, 0);
		return Arrays.ConstantTimeAreEqual(r, pk);
	}

	private static bool IsConsistentX448(byte[] sk, byte[] pk) {
		byte[] r = new byte[X448.PointSize];
		X448.ScalarMultBase(sk, 0, r, 0);
		return Arrays.ConstantTimeAreEqual(r, pk);
	}

	private static bool IsConsistentEd25519(byte[] sk, byte[] pk) {
		byte[] r = new byte[Ed25519.PublicKeySize];
		Ed25519.GeneratePublicKey(sk, 0, r, 0);
		return Arrays.ConstantTimeAreEqual(r, pk);
	}

	private static bool IsConsistentEd448(byte[] sk, byte[] pk) {
		byte[] r = new byte[Ed448.PublicKeySize];
		Ed448.GeneratePublicKey(sk, 0, r, 0);
		return Arrays.ConstantTimeAreEqual(r, pk);
	}

	private static byte[] EncodedPoint(ECPublicBcpgKey pub) {
		return BigIntegers.AsUnsignedByteArray(pub.EncodedPoint);
	}

	private static bool IsInRange(BigInteger x, BigInteger bound) {
		return x.Signum() > 0 && x.CompareTo(bound) < 0;
	}
}
