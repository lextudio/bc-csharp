namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using DsaPublicBcpgKey = Org.BouncyCastle.Bcpg.DsaPublicBcpgKey;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using DsaSecretBcpgKey = Org.BouncyCastle.Bcpg.DsaSecretBcpgKey;
using ECDHPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDHPublicBcpgKey;
using ECDsaPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDsaPublicBcpgKey;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicBcpgKey = Org.BouncyCastle.Bcpg.ECPublicBcpgKey;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ECSecretBcpgKey = Org.BouncyCastle.Bcpg.ECSecretBcpgKey;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicBcpgKey = Org.BouncyCastle.Bcpg.Ed25519PublicBcpgKey;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed25519SecretBcpgKey = Org.BouncyCastle.Bcpg.Ed25519SecretBcpgKey;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using Ed448PublicBcpgKey = Org.BouncyCastle.Bcpg.Ed448PublicBcpgKey;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using Ed448SecretBcpgKey = Org.BouncyCastle.Bcpg.Ed448SecretBcpgKey;
using EdDsaPublicBcpgKey = Org.BouncyCastle.Bcpg.EdDsaPublicBcpgKey;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using EdSecretBcpgKey = Org.BouncyCastle.Bcpg.EdSecretBcpgKey;
using ElGamalParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalParameters;
using ElGamalPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPrivateKeyParameters;
using ElGamalPublicBcpgKey = Org.BouncyCastle.Bcpg.ElGamalPublicBcpgKey;
using ElGamalPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPublicKeyParameters;
using ElGamalSecretBcpgKey = Org.BouncyCastle.Bcpg.ElGamalSecretBcpgKey;
using IGnuObjectIdentifiers = Org.BouncyCastle.Asn1.Gnu.IGnuObjectIdentifiers;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IPgpAlgorithmParameters = Org.BouncyCastle.Bcpg.OpenPgp.IPgpAlgorithmParameters;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MLDsaCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLDsaCompositePublicBcpgKey;
using MLDsaCompositeSecretBcpgKey = Org.BouncyCastle.Bcpg.MLDsaCompositeSecretBcpgKey;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using MLKemCompositePublicBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositePublicBcpgKey;
using MLKemCompositeSecretBcpgKey = Org.BouncyCastle.Bcpg.MLKemCompositeSecretBcpgKey;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using OctetArrayBcpgKey = Org.BouncyCastle.Bcpg.OctetArrayBcpgKey;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKdfParameters = Org.BouncyCastle.Bcpg.OpenPgp.PgpKdfParameters;
using PgpKeyConverter = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyConverter;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PrivateKeyReader = Org.BouncyCastle.Crypto.Utilities.PrivateKeyReader;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyReader = Org.BouncyCastle.Crypto.Utilities.PublicKeyReader;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;
using RsaSecretBcpgKey = Org.BouncyCastle.Bcpg.RsaSecretBcpgKey;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using SlhDsaPublicBcpgKey = Org.BouncyCastle.Bcpg.SlhDsaPublicBcpgKey;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;
using SlhDsaSecretBcpgKey = Org.BouncyCastle.Bcpg.SlhDsaSecretBcpgKey;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicBcpgKey = Org.BouncyCastle.Bcpg.X25519PublicBcpgKey;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X25519SecretBcpgKey = Org.BouncyCastle.Bcpg.X25519SecretBcpgKey;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;
using X448PublicBcpgKey = Org.BouncyCastle.Bcpg.X448PublicBcpgKey;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;
using X448SecretBcpgKey = Org.BouncyCastle.Bcpg.X448SecretBcpgKey;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

public partial class BcPgpKeyConverter : PgpKeyConverter {
	public virtual PgpPrivateKey GetPGPPrivateKey(PgpPublicKey pubKey, AsymmetricKeyParameter privKey) {
		IBcpgKey privPk = GetPrivateBCPGKey(pubKey.PublicKeyPacket, privKey);
		return new PgpPrivateKey(pubKey.KeyId, pubKey.PublicKeyPacket, privPk);
	}

	/// <summary>Create a version 4 PGPPublicKey from the passed in JCA one.</summary>
	/// <param name="algorithm">asymmetric algorithm type representing the public key.</param>
	/// <param name="pubKey">actual public key to associate.</param>
	/// <param name="time">date of creation.</param>
	/// <exception cref="PgpException">on key creation problem.</exception>
	/// <remarks>
	/// <para>
	/// Note: the time passed in affects the value of the key's keyID, so you probably only want
	/// to do this once for a JCA key, or make sure you keep track of the time you used.
	/// </para><para>Deprecated. use versioned <see cref="BcPgpKeyConverter.GetPGPPublicKey"/> instead</para>
	/// </remarks>
	public virtual PgpPublicKey GetPGPPublicKey(int algorithm, IPgpAlgorithmParameters algorithmParameters, AsymmetricKeyParameter pubKey, Date time) {
		return GetPGPPublicKey(PublicKeyPacket.Version4, algorithm, algorithmParameters, pubKey, time);
	}

	/// <summary>Create a PGPPublicKey from the passed in JCA one.</summary>
	/// <param name="version">key version.</param>
	/// <param name="algorithm">asymmetric algorithm type representing the public key.</param>
	/// <param name="pubKey">actual public key to associate.</param>
	/// <param name="time">date of creation.</param>
	/// <exception cref="PgpException">on key creation problem.</exception>
	/// <remarks>
	/// Note: the time passed in affects the value of the key's keyID, so you probably only want
	/// to do this once for a JCA key, or make sure you keep track of the time you used.
	/// </remarks>
	public virtual PgpPublicKey GetPGPPublicKey(int version, int algorithm, IPgpAlgorithmParameters algorithmParameters, AsymmetricKeyParameter pubKey, Date time) {
		IBcpgKey bcpgKey = GetPublicBCPGKey(algorithm, algorithmParameters, pubKey);
		return new PgpPublicKey(new PublicKeyPacket(version, algorithm, time, bcpgKey), new BcKeyFingerprintCalculator());
	}

	public virtual AsymmetricKeyParameter GetPrivateKey(PgpPrivateKey privKey) {
		PublicKeyPacket pubPk = privKey.PublicKeyPacket;
		IBcpgKey privPk = privKey.PrivateKeyDataPacket;
		try {
			switch (((int)pubPk.Algorithm)) {
			case IPublicKeyAlgorithmTags.Dsa:
				{
					DsaPublicBcpgKey dsaPub = (DsaPublicBcpgKey)pubPk.Key;
					DsaSecretBcpgKey dsaPriv = (DsaSecretBcpgKey)privPk;
					return new DsaPrivateKeyParameters(dsaPriv.X, new DsaParameters(dsaPub.P, dsaPub.Q, dsaPub.G));
				}
			case IPublicKeyAlgorithmTags.Ecdh:
				{
					ECDHPublicBcpgKey ecdhPub = (ECDHPublicBcpgKey)pubPk.Key;
					// Legacy XDH on Curve25519 (legacy X25519)
					// 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
					if (BcUtil.IsX25519(ecdhPub.CurveOid)) {
						return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(IEdECObjectIdentifiers.id_X25519, Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(((ECSecretBcpgKey)privPk).X))));
					}
					else if (IEdECObjectIdentifiers.id_X448.Equals(ecdhPub.CurveOid)) {
						return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(IEdECObjectIdentifiers.id_X448, Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(((ECSecretBcpgKey)privPk).X))));
					}
					else {
						return ImplGetPrivateKeyEC(ecdhPub, (ECSecretBcpgKey)privPk);
					}
				}
			// Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
			case IPublicKeyAlgorithmTags.X25519:
				{
					return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(IEdECObjectIdentifiers.id_X25519, X25519SecretBcpgKey.Length, privPk.GetEncoded()));
				}
			// Modern X448 (1.3.101.111)
			case IPublicKeyAlgorithmTags.X448:
				{
					return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(IEdECObjectIdentifiers.id_X448, X448SecretBcpgKey.Length, privPk.GetEncoded()));
				}
			case IPublicKeyAlgorithmTags.Ecdsa:
				{
					return ImplGetPrivateKeyEC((ECDsaPublicBcpgKey)pubPk.Key, (ECSecretBcpgKey)privPk);
				}
			// Legacy EdDSA (legacy Ed448, legacy Ed25519)
			case IPublicKeyAlgorithmTags.EddsaLegacy:
				{
					// Legacy Ed448 (1.3.101.113)
					if (((EdDsaPublicBcpgKey)pubPk.Key).CurveOid.Equals(IEdECObjectIdentifiers.id_Ed448)) {
						return ImplGetPrivateKeyPKCS8(IEdECObjectIdentifiers.id_Ed448, Ed448.SecretKeySize, privPk);
					}
					// Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
					return ImplGetPrivateKeyPKCS8(IEdECObjectIdentifiers.id_Ed25519, Ed25519.SecretKeySize, privPk);
				}
			// Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
			case IPublicKeyAlgorithmTags.Ed25519:
				{
					return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(IEdECObjectIdentifiers.id_Ed25519, Ed25519SecretBcpgKey.Length, privPk.GetEncoded()));
				}
			// Modern Ed448 (1.3.101.113)
			case IPublicKeyAlgorithmTags.Ed448:
				{
					return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(IEdECObjectIdentifiers.id_Ed448, Ed448SecretBcpgKey.Length, privPk.GetEncoded()));
				}
			case IPublicKeyAlgorithmTags.ElgamalEncrypt:
			case IPublicKeyAlgorithmTags.ElgamalGeneral:
				{
					ElGamalPublicBcpgKey elPub = (ElGamalPublicBcpgKey)pubPk.Key;
					ElGamalSecretBcpgKey elPriv = (ElGamalSecretBcpgKey)privPk;
					return new ElGamalPrivateKeyParameters(elPriv.X, new ElGamalParameters(elPub.P, elPub.G));
				}
			// RFC 9980 ML-DSA + EdDSA composites: EdDSA secret key || 32 octet ML-DSA seed
			case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
				{
					MLDsaCompositeSecretBcpgKey compPriv = (MLDsaCompositeSecretBcpgKey)privPk;
					int algorithm = ((int)pubPk.Algorithm);
					AsymmetricKeyParameter eddsaPriv;
					if (algorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519) {
						eddsaPriv = new Ed25519PrivateKeyParameters(compPriv.EdDSASecretKey);
					}
					else {
						eddsaPriv = new Ed448PrivateKeyParameters(compPriv.EdDSASecretKey);
					}
					// the seed form expands the signing key with ML-DSA.KeyGen_internal (RFC 9980 sec. 5.3.2.2)
					MLDsaPrivateKeyParameters mldsaPriv = new MLDsaPrivateKeyParameters(GetMLDSAParameters(algorithm), compPriv.MLDSASeed);
					return new BcPgpCompositeKeyParameters(true, eddsaPriv, mldsaPriv);
				}
			// RFC 9980 SLH-DSA: SK.seed || SK.prf || PK.seed || PK.root
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
				{
					return new SlhDsaPrivateKeyParameters(GetSLHDSAParameters(((int)pubPk.Algorithm)), ((SlhDsaSecretBcpgKey)privPk).GetKey());
				}
			// RFC 9980 ML-KEM + ECDH composites: ECDH secret key || 64 octet ML-KEM seed d || z
			case IPublicKeyAlgorithmTags.Mlkem768X25519:
			case IPublicKeyAlgorithmTags.Mlkem1024X448:
				{
					MLKemCompositeSecretBcpgKey compPriv = (MLKemCompositeSecretBcpgKey)privPk;
					int algorithm = ((int)pubPk.Algorithm);
					AsymmetricKeyParameter ecdhPriv;
					if (algorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) {
						ecdhPriv = new X25519PrivateKeyParameters(compPriv.ECDHSecretKey);
					}
					else {
						ecdhPriv = new X448PrivateKeyParameters(compPriv.ECDHSecretKey);
					}
					// the seed form expands the decapsulation key with ML-KEM.KeyGen_internal (RFC 9980 sec. 4.3.2.2)
					MLKemPrivateKeyParameters mlkemPriv = new MLKemPrivateKeyParameters(GetMLKEMParameters(algorithm), compPriv.MLKEMSeed);
					return new BcPgpCompositeKeyParameters(true, ecdhPriv, mlkemPriv);
				}
			case IPublicKeyAlgorithmTags.RsaEncrypt:
			case IPublicKeyAlgorithmTags.RsaGeneral:
			case IPublicKeyAlgorithmTags.RsaSign:
				{
					RsaPublicBcpgKey rsaPub = (RsaPublicBcpgKey)pubPk.Key;
					RsaSecretBcpgKey rsaPriv = (RsaSecretBcpgKey)privPk;
					return new RsaPrivateCrtKeyParameters(rsaPriv.Modulus, rsaPub.PublicExponent, rsaPriv.PrivateExponent, rsaPriv.PrimeP, rsaPriv.PrimeQ, rsaPriv.PrimeExponentP, rsaPriv.PrimeExponentQ, rsaPriv.CrtCoefficient);
				}
			default:
				throw new PgpException("unknown public key algorithm encountered: " + ((int)pubPk.Algorithm));
			}
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception constructing key", e);
		}
	}

	public virtual AsymmetricKeyParameter GetPublicKey(PgpPublicKey publicKey) {
		PublicKeyPacket publicPk = publicKey.PublicKeyPacket;
		try {
			switch (((int)publicPk.Algorithm)) {
			case IPublicKeyAlgorithmTags.Dsa:
				{
					DsaPublicBcpgKey dsaK = (DsaPublicBcpgKey)publicPk.Key;
					return new DsaPublicKeyParameters(dsaK.Y, new DsaParameters(dsaK.P, dsaK.Q, dsaK.G));
				}
			case IPublicKeyAlgorithmTags.Ecdh:
				{
					ECDHPublicBcpgKey ecdhK = (ECDHPublicBcpgKey)publicPk.Key;
					// Legacy XDH on Curve25519 (legacy X25519)
					// 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
					if (BcUtil.IsX25519(ecdhK.CurveOid)) {
						byte[] pEnc = BigIntegers.AsUnsignedByteArray(ecdhK.EncodedPoint);
						// skip the 0x40 header byte.
						if (pEnc.Length < 1 || 0x40 != pEnc[0]) {
							throw new System.ArgumentException("Invalid Curve25519 public key");
						}
						return ImplGetPublicKeyX509(IEdECObjectIdentifiers.id_X25519, pEnc, 1);
					}
					else if (ecdhK.CurveOid.Equals(IEdECObjectIdentifiers.id_X448)) {
						byte[] pEnc = BigIntegers.AsUnsignedByteArray(ecdhK.EncodedPoint);
						// skip the 0x40 header byte.
						if (pEnc.Length < 1 || 0x40 != pEnc[0]) {
							throw new System.ArgumentException("Invalid X448 public key");
						}
						return ImplGetPublicKeyX509(IEdECObjectIdentifiers.id_X448, pEnc, 1);
					}
					else {
						return ImplGetPublicKeyEC(ecdhK);
					}
				}
			// Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
			case IPublicKeyAlgorithmTags.X25519:
				{
					return ImplGetPublicKeyX509((X25519PublicBcpgKey)publicPk.Key, IEdECObjectIdentifiers.id_X25519);
				}
			// Modern X448 (1.3.101.111)
			case IPublicKeyAlgorithmTags.X448:
				{
					return ImplGetPublicKeyX509((X448PublicBcpgKey)publicPk.Key, IEdECObjectIdentifiers.id_X448);
				}
			case IPublicKeyAlgorithmTags.Ecdsa:
				{
					return ImplGetPublicKeyEC((ECDsaPublicBcpgKey)publicPk.Key);
				}
			// Legacy EdDSA (legacy Ed448, legacy Ed25519)
			case IPublicKeyAlgorithmTags.EddsaLegacy:
				{
					EdDsaPublicBcpgKey eddsaK = (EdDsaPublicBcpgKey)publicPk.Key;
					byte[] pEnc = BigIntegers.AsUnsignedByteArray(eddsaK.EncodedPoint);
					if (pEnc.Length < 1) {
						throw new System.ArgumentException("Invalid EdDSA public key");
					}
					// Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
					if (!eddsaK.CurveOid.Equals(IEdECObjectIdentifiers.id_Ed448)) {
						return ImplGetPublicKeyX509(IEdECObjectIdentifiers.id_Ed25519, pEnc, pEnc[0] == 0x40 ? 1 : 0);
					}
					// Legacy Ed448 (1.3.101.113)
					if (eddsaK.CurveOid.Equals(IEdECObjectIdentifiers.id_Ed448)) {
						return ImplGetPublicKeyX509(IEdECObjectIdentifiers.id_Ed448, pEnc, pEnc[0] == 0x40 ? 1 : 0);
					}
					throw new System.ArgumentException("Invalid EdDSA public key");
				}
			// Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
			case IPublicKeyAlgorithmTags.Ed25519:
				{
					return ImplGetPublicKeyX509((Ed25519PublicBcpgKey)publicPk.Key, IEdECObjectIdentifiers.id_Ed25519);
				}
			// Modern Ed448 (1.3.101.113)
			case IPublicKeyAlgorithmTags.Ed448:
				{
					return ImplGetPublicKeyX509((Ed448PublicBcpgKey)publicPk.Key, IEdECObjectIdentifiers.id_Ed448);
				}
			case IPublicKeyAlgorithmTags.ElgamalEncrypt:
			case IPublicKeyAlgorithmTags.ElgamalGeneral:
				{
					ElGamalPublicBcpgKey elK = (ElGamalPublicBcpgKey)publicPk.Key;
					return new ElGamalPublicKeyParameters(elK.Y, new ElGamalParameters(elK.P, elK.G));
				}
			// RFC 9980 ML-DSA + EdDSA composites
			case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
				{
					MLDsaCompositePublicBcpgKey compK = (MLDsaCompositePublicBcpgKey)publicPk.Key;
					int algorithm = ((int)publicPk.Algorithm);
					AsymmetricKeyParameter eddsaPub;
					if (algorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519) {
						eddsaPub = new Ed25519PublicKeyParameters(compK.EdDSAPublicKey);
					}
					else {
						eddsaPub = new Ed448PublicKeyParameters(compK.EdDSAPublicKey);
					}
					MLDsaPublicKeyParameters mldsaPub = new MLDsaPublicKeyParameters(GetMLDSAParameters(algorithm), compK.MLDSAPublicKey);
					return new BcPgpCompositeKeyParameters(false, eddsaPub, mldsaPub);
				}
			// RFC 9980 SLH-DSA
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
				{
					return new SlhDsaPublicKeyParameters(GetSLHDSAParameters(((int)publicPk.Algorithm)), ((SlhDsaPublicBcpgKey)publicPk.Key).GetKey());
				}
			// RFC 9980 ML-KEM + ECDH composites
			case IPublicKeyAlgorithmTags.Mlkem768X25519:
			case IPublicKeyAlgorithmTags.Mlkem1024X448:
				{
					MLKemCompositePublicBcpgKey compK = (MLKemCompositePublicBcpgKey)publicPk.Key;
					int algorithm = ((int)publicPk.Algorithm);
					AsymmetricKeyParameter ecdhPub;
					if (algorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) {
						ecdhPub = new X25519PublicKeyParameters(compK.ECDHPublicKey);
					}
					else {
						ecdhPub = new X448PublicKeyParameters(compK.ECDHPublicKey);
					}
					// the constructor applies the FIPS 203 sec. 7.2 modulus check to the encapsulation key
					MLKemPublicKeyParameters mlkemPub = new MLKemPublicKeyParameters(GetMLKEMParameters(algorithm), compK.MLKEMPublicKey);
					return new BcPgpCompositeKeyParameters(false, ecdhPub, mlkemPub);
				}
			case IPublicKeyAlgorithmTags.RsaEncrypt:
			case IPublicKeyAlgorithmTags.RsaGeneral:
			case IPublicKeyAlgorithmTags.RsaSign:
				{
					RsaPublicBcpgKey rsaK = (RsaPublicBcpgKey)publicPk.Key;
					return new RsaKeyParameters(false, rsaK.Modulus, rsaK.PublicExponent);
				}
			default:
				throw new PgpException("unknown public key algorithm encountered: " + ((int)publicKey.Algorithm));
			}
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("exception constructing public key", e);
		}
	}

	private IBcpgKey GetPrivateBCPGKey(PublicKeyPacket pubKey, AsymmetricKeyParameter privKey) {
		switch (((int)pubKey.Algorithm)) {
		case IPublicKeyAlgorithmTags.Dsa:
			{
				DsaPrivateKeyParameters dsK = (DsaPrivateKeyParameters)privKey;
				return new DsaSecretBcpgKey(dsK.X);
			}
		case IPublicKeyAlgorithmTags.Ecdh:
			{
				// Legacy XDH on Curve25519 (legacy X25519)
				// 1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110
				if (privKey is X25519PrivateKeyParameters) {
					return new ECSecretBcpgKey(new BigInteger(1, Arrays.ReverseInPlace(((X25519PrivateKeyParameters)privKey).GetEncoded())));
				}
				else if (privKey is X448PrivateKeyParameters) {
					return new ECSecretBcpgKey(new BigInteger(1, Arrays.ReverseInPlace(((X448PrivateKeyParameters)privKey).GetEncoded())));
				}
				else {
					ECPrivateKeyParameters ecK = (ECPrivateKeyParameters)privKey;
					return new ECSecretBcpgKey(ecK.D);
				}
			}
		// Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
		case IPublicKeyAlgorithmTags.X25519:
			{
				return new X25519SecretBcpgKey(((X25519PrivateKeyParameters)privKey).GetEncoded());
			}
		// Modern X448 (1.3.101.111)
		case IPublicKeyAlgorithmTags.X448:
			{
				return new X448SecretBcpgKey(((X448PrivateKeyParameters)privKey).GetEncoded());
			}
		case IPublicKeyAlgorithmTags.Ecdsa:
			{
				ECPrivateKeyParameters ecK = (ECPrivateKeyParameters)privKey;
				return new ECSecretBcpgKey(ecK.D);
			}
		// Legacy EdDSA
		case IPublicKeyAlgorithmTags.EddsaLegacy:
			{
				// Legacy Ed25519 (1.3.101.112 & 1.3.6.1.4.1.11591.15.1)
				if (privKey is Ed25519PrivateKeyParameters) {
					return new EdSecretBcpgKey(new BigInteger(1, ((Ed25519PrivateKeyParameters)privKey).GetEncoded()));
				}
				else {
					return new EdSecretBcpgKey(new BigInteger(1, ((Ed448PrivateKeyParameters)privKey).GetEncoded()));
				}
			}
		// Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
		case IPublicKeyAlgorithmTags.Ed25519:
			{
				return new Ed25519SecretBcpgKey(((Ed25519PrivateKeyParameters)privKey).GetEncoded());
			}
		// Modern Ed448 (1.3.101.113)
		case IPublicKeyAlgorithmTags.Ed448:
			{
				return new Ed448SecretBcpgKey(((Ed448PrivateKeyParameters)privKey).GetEncoded());
			}
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			{
				ElGamalPrivateKeyParameters esK = (ElGamalPrivateKeyParameters)privKey;
				return new ElGamalSecretBcpgKey(esK.X);
			}
		// RFC 9980 ML-DSA + EdDSA composites
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			{
				int algorithm = ((int)pubKey.Algorithm);
				BcPgpCompositeKeyParameters comp = GetCompositeKey(algorithm, privKey);
				byte[] eddsaEnc;
				if (algorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519) {
					eddsaEnc = ((Ed25519PrivateKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				else {
					eddsaEnc = ((Ed448PrivateKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				MLDsaPrivateKeyParameters mldsaPriv = (MLDsaPrivateKeyParameters)comp.PostQuantumKey;
				CheckParameters(algorithm, GetMLDSAParameters(algorithm), mldsaPriv.Parameters);
				byte[] seed = mldsaPriv.GetSeed();
				if (seed == null) {
					throw new PgpException("ML-DSA private key carries no seed - RFC 9980 sec. 5.3.2.2 stores the secret key in seed format only");
				}
				return new MLDsaCompositeSecretBcpgKey(algorithm, eddsaEnc, seed);
			}
		// RFC 9980 SLH-DSA
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			{
				int algorithm = ((int)pubKey.Algorithm);
				SlhDsaPrivateKeyParameters slhPriv = (SlhDsaPrivateKeyParameters)privKey;
				CheckParameters(algorithm, GetSLHDSAParameters(algorithm), slhPriv.Parameters);
				return new SlhDsaSecretBcpgKey(algorithm, slhPriv.GetEncoded());
			}
		// RFC 9980 ML-KEM + ECDH composites
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			{
				int algorithm = ((int)pubKey.Algorithm);
				BcPgpCompositeKeyParameters comp = GetCompositeKey(algorithm, privKey);
				byte[] ecdhEnc;
				if (algorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) {
					ecdhEnc = ((X25519PrivateKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				else {
					ecdhEnc = ((X448PrivateKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				MLKemPrivateKeyParameters mlkemPriv = (MLKemPrivateKeyParameters)comp.PostQuantumKey;
				CheckParameters(algorithm, GetMLKEMParameters(algorithm), mlkemPriv.Parameters);
				byte[] seed = mlkemPriv.GetSeed();
				if (seed == null) {
					throw new PgpException("ML-KEM private key carries no seed - RFC 9980 sec. 4.3.2.2 stores the secret key in seed format only");
				}
				return new MLKemCompositeSecretBcpgKey(algorithm, ecdhEnc, seed);
			}
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaSign:
			{
				RsaPrivateCrtKeyParameters rsK = (RsaPrivateCrtKeyParameters)privKey;
				return new RsaSecretBcpgKey(rsK.Exponent, rsK.P, rsK.Q);
			}
		default:
			throw new PgpException("unknown public key algorithm encountered: " + ((int)pubKey.Algorithm));
		}
	}

	private IBcpgKey GetPublicBCPGKey(int algorithm, IPgpAlgorithmParameters algorithmParameters, AsymmetricKeyParameter pubKey) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.RsaSign:
			{
				RsaKeyParameters rK = (RsaKeyParameters)pubKey;
				return new RsaPublicBcpgKey(rK.Modulus, rK.Exponent);
			}
		case IPublicKeyAlgorithmTags.Dsa:
			{
				DsaPublicKeyParameters dK = (DsaPublicKeyParameters)pubKey;
				DsaParameters dP = dK.Parameters;
				return new DsaPublicBcpgKey(dP.P, dP.Q, dP.G, dK.Y);
			}
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			{
				ElGamalPublicKeyParameters eK = (ElGamalPublicKeyParameters)pubKey;
				ElGamalParameters eS = eK.Parameters;
				return new ElGamalPublicBcpgKey(eS.P, eS.G, eK.Y);
			}
		// NIST, Brainpool, Legacy X25519, Legacy X448
		case IPublicKeyAlgorithmTags.Ecdh:
			{
				// Legacy X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
				if (pubKey is X25519PublicKeyParameters) {
					byte[] pointEnc = new byte[1 + X25519PublicKeyParameters.KeySize];
					pointEnc[0] = 0x40;
					((X25519PublicKeyParameters)pubKey).Encode(pointEnc, 1);
					PgpKdfParameters kdfParams = ImplGetKdfParameters(CryptlibObjectIdentifiers.curvey25519, algorithmParameters);
					return new ECDHPublicBcpgKey(CryptlibObjectIdentifiers.curvey25519, new BigInteger(1, pointEnc), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)kdfParams.HashAlgorithm)), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)kdfParams.SymmetricWrapAlgorithm)));
				}
				// Legacy X448 (1.3.101.111)
				if (pubKey is X448PublicKeyParameters) {
					byte[] pointEnc = new byte[1 + X448PublicKeyParameters.KeySize];
					pointEnc[0] = 0x40;
					((X448PublicKeyParameters)pubKey).Encode(pointEnc, 1);
					PgpKdfParameters kdfParams = ImplGetKdfParameters(IEdECObjectIdentifiers.id_X448, algorithmParameters);
					return new ECDHPublicBcpgKey(IEdECObjectIdentifiers.id_X448, new BigInteger(1, pointEnc), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)kdfParams.HashAlgorithm)), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)kdfParams.SymmetricWrapAlgorithm)));
				}
				// NIST, Brainpool etc.
				ECPublicKeyParameters ecK = (ECPublicKeyParameters)pubKey;
				ECNamedDomainParameters parameters = (ECNamedDomainParameters)ecK.Parameters;
				PgpKdfParameters kdfParams_1 = ImplGetKdfParameters(parameters.Name, algorithmParameters);
				return new ECDHPublicBcpgKey(parameters.Name, ecK.Q, (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)kdfParams_1.HashAlgorithm)), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)kdfParams_1.SymmetricWrapAlgorithm)));
			}
		case IPublicKeyAlgorithmTags.Ecdsa:
			{
				ECPublicKeyParameters ecK = (ECPublicKeyParameters)pubKey;
				ECNamedDomainParameters parameters = (ECNamedDomainParameters)ecK.Parameters;
				return new ECDsaPublicBcpgKey(parameters.Name, ecK.Q);
			}
		// Legacy Ed255519, Legacy Ed448
		case IPublicKeyAlgorithmTags.EddsaLegacy:
			{
				// Legacy Ed25519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
				if (pubKey is Ed25519PublicKeyParameters) {
					byte[] pointEnc = new byte[1 + Ed25519PublicKeyParameters.KeySize];
					pointEnc[0] = 0x40;
					((Ed25519PublicKeyParameters)pubKey).Encode(pointEnc, 1);
					return new EdDsaPublicBcpgKey(IGnuObjectIdentifiers.Ed25519, new BigInteger(1, pointEnc));
				}
				else if (pubKey is Ed448PublicKeyParameters) {
					byte[] pointEnc = new byte[1 + Ed448PublicKeyParameters.KeySize];
					pointEnc[0] = 0x40;
					((Ed448PublicKeyParameters)pubKey).Encode(pointEnc, 1);
					return new EdDsaPublicBcpgKey(IEdECObjectIdentifiers.id_Ed448, new BigInteger(1, pointEnc));
				}
				else {
					throw new PgpException("Unknown LegacyEdDSA key type: " + pubKey.GetType().GetName());
				}
			}
		// Modern Ed22519 (1.3.6.1.4.1.11591.15.1 & 1.3.101.112)
		case IPublicKeyAlgorithmTags.Ed25519:
			{
				byte[] pointEnc = new byte[Ed25519PublicKeyParameters.KeySize];
				((Ed25519PublicKeyParameters)pubKey).Encode(pointEnc, 0);
				return new Ed25519PublicBcpgKey(pointEnc);
			}
		// Modern Ed448 (1.3.101.113)
		case IPublicKeyAlgorithmTags.Ed448:
			{
				byte[] pointEnc = new byte[Ed448PublicKeyParameters.KeySize];
				((Ed448PublicKeyParameters)pubKey).Encode(pointEnc, 0);
				return new Ed448PublicBcpgKey(pointEnc);
			}
		// Modern X25519 (1.3.6.1.4.1.3029.1.5.1 & 1.3.101.110)
		case IPublicKeyAlgorithmTags.X25519:
			{
				byte[] pointEnc = new byte[X25519PublicKeyParameters.KeySize];
				((X25519PublicKeyParameters)pubKey).Encode(pointEnc, 0);
				return new X25519PublicBcpgKey(pointEnc);
			}
		// Modern X448 (1.3.101.111)
		case IPublicKeyAlgorithmTags.X448:
			{
				byte[] pointEnc = new byte[X448PublicKeyParameters.KeySize];
				((X448PublicKeyParameters)pubKey).Encode(pointEnc, 0);
				return new X448PublicBcpgKey(pointEnc);
			}
		// RFC 9980 ML-DSA + EdDSA composites
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			{
				BcPgpCompositeKeyParameters comp = GetCompositeKey(algorithm, pubKey);
				byte[] eddsaEnc;
				if (algorithm == IPublicKeyAlgorithmTags.MLDSA65_Ed25519) {
					eddsaEnc = ((Ed25519PublicKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				else {
					eddsaEnc = ((Ed448PublicKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				MLDsaPublicKeyParameters mldsaPub = (MLDsaPublicKeyParameters)comp.PostQuantumKey;
				CheckParameters(algorithm, GetMLDSAParameters(algorithm), mldsaPub.Parameters);
				return new MLDsaCompositePublicBcpgKey(algorithm, eddsaEnc, mldsaPub.GetEncoded());
			}
		// RFC 9980 SLH-DSA
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			{
				SlhDsaPublicKeyParameters slhPub = (SlhDsaPublicKeyParameters)pubKey;
				CheckParameters(algorithm, GetSLHDSAParameters(algorithm), slhPub.Parameters);
				return new SlhDsaPublicBcpgKey(algorithm, slhPub.GetEncoded());
			}
		// RFC 9980 ML-KEM + ECDH composites
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			{
				BcPgpCompositeKeyParameters comp = GetCompositeKey(algorithm, pubKey);
				byte[] ecdhEnc;
				if (algorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) {
					ecdhEnc = ((X25519PublicKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				else {
					ecdhEnc = ((X448PublicKeyParameters)comp.TraditionalKey).GetEncoded();
				}
				MLKemPublicKeyParameters mlkemPub = (MLKemPublicKeyParameters)comp.PostQuantumKey;
				CheckParameters(algorithm, GetMLKEMParameters(algorithm), mlkemPub.Parameters);
				return new MLKemCompositePublicBcpgKey(algorithm, ecdhEnc, mlkemPub.GetEncoded());
			}
		default:
			{
				throw new PgpException("unknown public key algorithm encountered: " + algorithm);
			}
		}
	}

	private AsymmetricKeyParameter ImplGetPublicKeyX509(OctetArrayBcpgKey eddsaK, DerObjectIdentifier algorithm) {
		return PublicKeyReader.CreateKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm), eddsaK.GetKey()));
	}

	private AsymmetricKeyParameter ImplGetPublicKeyX509(DerObjectIdentifier algorithm, byte[] pEnc, int pEncOff) {
		return PublicKeyReader.CreateKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm), Arrays.CopyOfRange(pEnc, pEncOff, pEnc.Length)));
	}

	private ECNamedDomainParameters ImplGetParametersEC(ECPublicBcpgKey ecPub) {
		DerObjectIdentifier curveOID = ecPub.CurveOid;
		X9ECParameters x9 = BcUtil.GetX9Parameters(curveOID);
		return new ECNamedDomainParameters(curveOID, x9.Curve, x9.G, x9.N, x9.H);
	}

	private AsymmetricKeyParameter ImplGetPrivateKeyEC(ECPublicBcpgKey ecPub, ECSecretBcpgKey ecPriv) {
		ECNamedDomainParameters parameters = ImplGetParametersEC(ecPub);
		return new ECPrivateKeyParameters(ecPriv.X, parameters);
	}

	private AsymmetricKeyParameter ImplGetPrivateKeyPKCS8(DerObjectIdentifier algorithm, int keySize, IBcpgKey privPk) {
		return PrivateKeyReader.CreateKey(GetPrivateKeyInfo(algorithm, BigIntegers.AsUnsignedByteArray(keySize, ((EdSecretBcpgKey)privPk).X)));
	}

	private AsymmetricKeyParameter ImplGetPublicKeyEC(ECPublicBcpgKey ecPub) {
		ECNamedDomainParameters parameters = ImplGetParametersEC(ecPub);
		ECPoint pubPoint = BcUtil.DecodePoint(ecPub.EncodedPoint, parameters.Curve);
		return new ECPublicKeyParameters(pubPoint, parameters);
	}

	private static BcPgpCompositeKeyParameters GetCompositeKey(int algorithm, AsymmetricKeyParameter key) {
		if (!(key is BcPgpCompositeKeyParameters)) {
			throw new PgpException("public key algorithm " + algorithm + " requires a BcPGPCompositeKeyParameters, got " + key.GetType().GetName());
		}
		return (BcPgpCompositeKeyParameters)key;
	}

	private static void CheckParameters(int algorithm, object expected, object actual) {
		if (expected != actual) {
			throw new PgpException("component key parameters " + actual + " do not match public key algorithm " + algorithm);
		}
	}

	/// <summary>Return the ML-DSA parameter set of an RFC 9980 ML-DSA + EdDSA composite algorithm.</summary>
	/// <param name="algorithm">
	/// <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> or <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </param>
	/// <returns>ML-DSA-65 or ML-DSA-87</returns>
	public static MLDsaParameters GetMLDSAParameters(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			return MLDsaParameters.ml_dsa_65;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return MLDsaParameters.ml_dsa_87;
		default:
			throw new System.ArgumentException("not an ML-DSA composite algorithm: " + algorithm);
		}
	}

	/// <summary>Return the SLH-DSA parameter set of an RFC 9980 SLH-DSA algorithm.</summary>
	/// <param name="algorithm">one of the SLH-DSA code points</param>
	/// <returns>SLH-DSA-SHAKE-128s, -128f or -256s</returns>
	public static SlhDsaParameters GetSLHDSAParameters(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
			return SlhDsaParameters.slh_dsa_shake_128s;
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			return SlhDsaParameters.slh_dsa_shake_128f;
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			return SlhDsaParameters.slh_dsa_shake_256s;
		default:
			throw new System.ArgumentException("not an SLH-DSA algorithm: " + algorithm);
		}
	}

	/// <summary>Return the ML-KEM parameter set of an RFC 9980 ML-KEM + ECDH composite algorithm.</summary>
	/// <param name="algorithm">
	/// <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </param>
	/// <returns>ML-KEM-768 or ML-KEM-1024</returns>
	public static MLKemParameters GetMLKEMParameters(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
			return MLKemParameters.ml_kem_768;
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return MLKemParameters.ml_kem_1024;
		default:
			throw new System.ArgumentException("not an ML-KEM composite algorithm: " + algorithm);
		}
	}
}
