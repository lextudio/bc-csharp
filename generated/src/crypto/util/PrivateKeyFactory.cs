namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CmceParameters = Org.BouncyCastle.Crypto.Parameters.CmceParameters;
using CmcePrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePrivateKeyParameters;
using ICryptoProObjectIdentifiers = Org.BouncyCastle.Asn1.CryptoPro.ICryptoProObjectIdentifiers;
using DHParameter = Org.BouncyCastle.Asn1.Pkcs.DHParameter;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaParameter = Org.BouncyCastle.Asn1.X509.DsaParameter;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECGost3410NamedCurves = Org.BouncyCastle.Asn1.CryptoPro.ECGost3410NamedCurves;
using ECGost3410Parameters = Org.BouncyCastle.Crypto.Parameters.ECGost3410Parameters;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPrivateKey = Org.BouncyCastle.Asn1.Sec.ECPrivateKey;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using ElGamalParameter = Org.BouncyCastle.Internal.Asn1.Oiw.ElGamalParameter;
using ElGamalParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalParameters;
using ElGamalPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPrivateKeyParameters;
using FrodoKemParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemParameters;
using FrodoKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPrivateKeyParameters;
using Gost3410PublicKeyAlgParameters = Org.BouncyCastle.Asn1.CryptoPro.Gost3410PublicKeyAlgParameters;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using IEdECObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Edec.IEdECObjectIdentifiers;
using IIsaraObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Isara.IIsaraObjectIdentifiers;
using IIsoiecObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Iso.IIsoiecObjectIdentifiers;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Rosstandart.IRosstandartObjectIdentifiers;
using IIanaObjectIdentifiers = Org.BouncyCastle.Asn1.Iana.IIanaObjectIdentifiers;
using MLDsaEngine = Org.BouncyCastle.Crypto.Signers.MLDsa.MLDsaEngine;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using RsaPrivateKey = Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKey;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;
using X962Parameters = Org.BouncyCastle.Asn1.X9.X962Parameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;
using XWingPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingPrivateKeyParameters;

/// <summary>Factory for creating private key objects from PKCS8 PrivateKeyInfo objects.</summary>
public partial class PrivateKeyReader {
	/// <summary>Create a private key parameter from a PKCS8 PrivateKeyInfo encoding.</summary>
	/// <param name="privateKeyInfoData">the PrivateKeyInfo encoding</param>
	/// <returns>a suitable private key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(byte[] privateKeyInfoData) {
		if (privateKeyInfoData == null) {
			throw new System.ArgumentException("privateKeyInfoData array null");
		}
		if (privateKeyInfoData.Length == 0) {
			throw new System.ArgumentException("privateKeyInfoData array empty");
		}
		return CreateKey(PrivateKeyInfo.GetInstance(Asn1Object.FromByteArray(privateKeyInfoData)));
	}

	/// <summary>
	/// Create a private key parameter from a PKCS8 PrivateKeyInfo encoding read from a
	/// stream.
	/// </summary>
	/// <param name="inStr">the stream to read the PrivateKeyInfo encoding from</param>
	/// <returns>a suitable private key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(InputStream inStr) {
		return CreateKey(PrivateKeyInfo.GetInstance((new Asn1InputStream(inStr)).ReadObject()));
	}

	/// <summary>Create a private key parameter from the passed in PKCS8 PrivateKeyInfo object.</summary>
	/// <param name="keyInfo">the PrivateKeyInfo object containing the key material</param>
	/// <returns>a suitable private key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(PrivateKeyInfo keyInfo) {
		if (keyInfo == null) {
			throw new System.ArgumentException("keyInfo argument null");
		}
		AlgorithmIdentifier algId = keyInfo.PrivateKeyAlgorithm;
		DerObjectIdentifier algOID = algId.Algorithm;
		if (algOID.Equals(IPkcsObjectIdentifiers.RsaEncryption) || algOID.Equals(IPkcsObjectIdentifiers.IdRsassaPss) || algOID.Equals(IX509ObjectIdentifiers.IdEARsa)) {
			RsaPrivateKey keyStructure = RsaPrivateKey.GetInstance(keyInfo.ParsePrivateKey());
			return new RsaPrivateCrtKeyParameters(keyStructure.GetModulus(), keyStructure.GetPublicExponent(), keyStructure.PrivateExponent, keyStructure.Prime1, keyStructure.Prime2, keyStructure.Exponent1, keyStructure.Exponent2, keyStructure.Coefficient);
		}
		else if (algOID.Equals(IPkcsObjectIdentifiers.DhKeyAgreement)) {
			DHParameter @params = DHParameter.GetInstance(RequiredParameters(algId, "DH"));
			DerInteger derX = DerInteger.GetInstance(keyInfo.ParsePrivateKey());
			BigInteger lVal = @params.L;
			int l = lVal == null ? 0 : lVal.IntValue();
			DHParameters dhParams = new DHParameters(@params.P, @params.G, null, l);
			return new DHPrivateKeyParameters(derX.Value, dhParams);
		}
		else if (algOID.Equals(IOiwObjectIdentifiers.elGamalAlgorithm)) {
			ElGamalParameter @params = ElGamalParameter.GetInstance(RequiredParameters(algId, "ElGamal"));
			DerInteger derX = DerInteger.GetInstance(keyInfo.ParsePrivateKey());
			return new ElGamalPrivateKeyParameters(derX.Value, new ElGamalParameters(@params.P, @params.GetG()));
		}
		else if (algOID.Equals(IX9ObjectIdentifiers.IdDsa)) {
			DerInteger derX = DerInteger.GetInstance(keyInfo.ParsePrivateKey());
			Asn1Encodable algParameters = algId.Parameters;
			DsaParameters parameters = null;
			if (algParameters != null) {
				DsaParameter @params = DsaParameter.GetInstance(algParameters.ToAsn1Object());
				parameters = new DsaParameters(@params.P, @params.Q, @params.G);
			}
			return new DsaPrivateKeyParameters(derX.Value, parameters);
		}
		else if (algOID.Equals(IX9ObjectIdentifiers.IdECPublicKey)) {
			/*
			 * TODO Consistency checks in case parameters and/or public key are specified at both the
			 * PrivateKeyInfo and ECPrivateKey levels?
			 */
			ECPrivateKey ecPrivateKey = ECPrivateKey.GetInstance(keyInfo.ParsePrivateKey());
			// RFC 5480 puts the curve in the algorithm parameters; RFC 5915 also allows it in the
			// ECPrivateKey, which is used when the algorithm carries none
			Asn1Encodable curve = algId.Parameters;
			if (curve == null) {
				curve = ecPrivateKey.ParametersObject;
			}
			if (curve == null) {
				throw new System.ArgumentException("EC private key requires curve parameters");
			}
			X962Parameters parameters = X962Parameters.GetInstance(curve.ToAsn1Object());
			ECDomainParameters domainParams;
			if (parameters.IsNamedCurve) {
				DerObjectIdentifier oid = DerObjectIdentifier.GetInstance(parameters.Parameters);
				domainParams = ECNamedDomainParameters.Lookup(oid);
			}
			else {
				X9ECParameters x9 = X9ECParameters.GetInstance(parameters.Parameters);
				domainParams = new ECDomainParameters(x9);
			}
			BigInteger d = ecPrivateKey.Key;
			return new ECPrivateKeyParameters(d, domainParams);
		}
		else if (algOID.Equals(IEdECObjectIdentifiers.id_X25519)) {
			// Java 11 bug: exact length of X25519/X448 secret used in Java 11
			if (X25519PrivateKeyParameters.KeySize == keyInfo.PrivateKeyLength) {
				return new X25519PrivateKeyParameters(keyInfo.PrivateKey.GetOctets());
			}
			return new X25519PrivateKeyParameters(GetRawKey(keyInfo));
		}
		else if (algOID.Equals(IEdECObjectIdentifiers.id_X448)) {
			// Java 11 bug: exact length of X25519/X448 secret used in Java 11
			if (X448PrivateKeyParameters.KeySize == keyInfo.PrivateKeyLength) {
				return new X448PrivateKeyParameters(keyInfo.PrivateKey.GetOctets());
			}
			return new X448PrivateKeyParameters(GetRawKey(keyInfo));
		}
		else if (algOID.Equals(IEdECObjectIdentifiers.id_Ed25519)) {
			return new Ed25519PrivateKeyParameters(GetRawKey(keyInfo));
		}
		else if (algOID.Equals(IEdECObjectIdentifiers.id_Ed448)) {
			return new Ed448PrivateKeyParameters(GetRawKey(keyInfo));
		}
		else if (Utils.mldsaParams.ContainsKey(algOID)) {
			MLDsaParameters mldsaParams = Utils.MldsaParamsLookup(algOID);
			Asn1Object mldsaKey = ParsePrivateKeyChoice(keyInfo.PrivateKey, 32, MldsaExpandedKeyLength(mldsaParams), mldsaParams.Name);
			MLDsaPublicKeyParameters pubParams = null;
			if (keyInfo.PublicKeyData != null) {
				pubParams = PublicKeyReader.MLDsaConverter.GetPublicKeyParams(mldsaParams, keyInfo.PublicKeyData);
			}
			if (mldsaKey is Asn1TaggedObject) {
				// RFC 9881 sec. 6: seed [0] OCTET STRING (SIZE (32))
				byte[] seed = Asn1OctetString.GetInstance((Asn1TaggedObject)mldsaKey, false).GetOctets();
				CheckChoiceLength(seed, 32, mldsaParams.Name, "seed");
				return new MLDsaPrivateKeyParameters(mldsaParams, seed, pubParams);
			}
			else if (mldsaKey is Asn1OctetString) {
				// RFC 9881 sec. 6: expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896)); the constructor rejects any
				// other length but the 32 bytes of a seed, which parsePrivateKeyChoice only lets through for the
				// pre-RFC forms of the seed
				return new MLDsaPrivateKeyParameters(mldsaParams, ((Asn1OctetString)mldsaKey).GetOctets(), pubParams);
			}
			else if (mldsaKey is Asn1Sequence) {
				// RFC 9881 sec. 6: both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING (SIZE (n)) }
				Asn1Sequence keySeq = (Asn1Sequence)mldsaKey;
				if (keySeq.Count != 2) {
					throw new System.ArgumentException("invalid " + mldsaParams.Name + " private key: both must have 2 elements");
				}
				byte[] seed = Asn1OctetString.GetInstance(keySeq.GetObjectAt(0)).GetOctets();
				byte[] encoding = Asn1OctetString.GetInstance(keySeq.GetObjectAt(1)).GetOctets();
				CheckChoiceLength(seed, 32, mldsaParams.Name, "seed");
				MLDsaPrivateKeyParameters mldsaPriv = new MLDsaPrivateKeyParameters(mldsaParams, seed, pubParams);
				/*
				 * RFC 9881 8.2. When receiving a private key that contains both the seed and the expandedKey, the
				 * recipient SHOULD perform a seed consistency check [..] If the check is done and the seed and the
				 * expandedKey are not consistent, the recipient MUST reject the private key as malformed.
				 */
				byte[] expanded = mldsaPriv.GetEncoded();
				CheckChoiceLength(encoding, expanded.Length, mldsaParams.Name, "expandedKey");
				if (!Arrays.ConstantTimeAreEqual(expanded, encoding)) {
					throw new System.ArgumentException("inconsistent " + mldsaParams.Name + " private key");
				}
				return mldsaPriv;
			}
			throw new System.ArgumentException("invalid " + mldsaParams.Name + " private key");
		}
		else if (algOID.Equals(IPkcsObjectIdentifiers.IdAlgHssLmsHashsig)) {
			return LmsKeyUtil.CreatePrivateKey(keyInfo);
		}
		else if (algOID.Equals(IPqcObjectIdentifiers.xmss) || algOID.Equals(IPqcObjectIdentifiers.xmss_mt) || algOID.Equals(IIsaraObjectIdentifiers.id_alg_xmss) || algOID.Equals(IIsaraObjectIdentifiers.id_alg_xmssmt) || algOID.Equals(IIanaObjectIdentifiers.id_alg_xmss_hashsig) || algOID.Equals(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig)) {
			AsymmetricKeyParameter key = XmssKeyUtil.CreatePrivateKey(keyInfo);
			// the helper answers null for a key it does not handle, and in the legacy Ant
			// distributions that excludes XMSS it is a stub that answers null for every key. Say so
			// here rather than handing the null back to the caller, where it would surface as an
			// unrelated NullPointerException: before these six OIDs were routed here they fell
			// through to the same message below.
			if (key == null) {
				throw new Org.BouncyCastle.Sharpen.RuntimeException("algorithm identifier in private key not recognised");
			}
			return key;
		}
		else if (algOID.Equals(IIsoiecObjectIdentifiers.frodokem976_shake) || algOID.Equals(IIsoiecObjectIdentifiers.frodokem1344_shake) || algOID.Equals(IIsoiecObjectIdentifiers.efrodokem976_shake) || algOID.Equals(IIsoiecObjectIdentifiers.efrodokem1344_shake) || algOID.Equals(IIsoiecObjectIdentifiers.frodokem976_aes) || algOID.Equals(IIsoiecObjectIdentifiers.frodokem1344_aes) || algOID.Equals(IIsoiecObjectIdentifiers.efrodokem976_aes) || algOID.Equals(IIsoiecObjectIdentifiers.efrodokem1344_aes)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			FrodoKemParameters fParams = Utils.FrodoKemParamsLookup(algOID);
			return new FrodoKemPrivateKeyParameters(fParams, keyEnc);
		}
		else if (algOID.Equals(IBCObjectIdentifiers.xwing)) {
			// draft-connolly-cfrg-xwing-kem 5.8.2: the privateKey OCTET STRING holds the raw 32-byte seed
			byte[] seed = keyInfo.PrivateKey.GetOctets();
			if (seed.Length != 32) {
				throw new System.IO.IOException("X-Wing private key must be a 32 byte seed");
			}
			return new XWingPrivateKeyParameters(seed);
		}
		else if (algOID.Equals(INistObjectIdentifiers.id_alg_ml_kem_512) || algOID.Equals(INistObjectIdentifiers.id_alg_ml_kem_768) || algOID.Equals(INistObjectIdentifiers.id_alg_ml_kem_1024)) {
			MLKemParameters mlkemParams = Utils.MlkemParamsLookup(algOID);
			Asn1Object mlkemKey = ParsePrivateKeyChoice(keyInfo.PrivateKey, 64, MlkemExpandedKeyLength(mlkemParams), mlkemParams.Name);
			MLKemPublicKeyParameters pubParams = null;
			if (keyInfo.PublicKeyData != null) {
				pubParams = PublicKeyReader.MLKemConverter.GetPublicKeyParams(mlkemParams, keyInfo.PublicKeyData);
			}
			if (mlkemKey is Asn1TaggedObject) {
				// RFC 9935 sec. 6: seed [0] OCTET STRING (SIZE (64))
				byte[] seed = Asn1OctetString.GetInstance((Asn1TaggedObject)mlkemKey, false).GetOctets();
				CheckChoiceLength(seed, 64, mlkemParams.Name, "seed");
				return new MLKemPrivateKeyParameters(mlkemParams, seed, pubParams);
			}
			else if (mlkemKey is Asn1OctetString) {
				// RFC 9935 sec. 6: expandedKey OCTET STRING (SIZE (1632 | 2400 | 3168)); the constructor rejects any
				// other length but the 64 bytes of a seed, which parsePrivateKeyChoice only lets through for the
				// pre-RFC forms of the seed
				return new MLKemPrivateKeyParameters(mlkemParams, ((Asn1OctetString)mlkemKey).GetOctets(), pubParams);
			}
			else if (mlkemKey is Asn1Sequence) {
				// RFC 9935 sec. 6: both SEQUENCE { seed OCTET STRING (SIZE (64)), expandedKey OCTET STRING (SIZE (n)) }
				Asn1Sequence keySeq = (Asn1Sequence)mlkemKey;
				if (keySeq.Count != 2) {
					throw new System.ArgumentException("invalid " + mlkemParams.Name + " private key: both must have 2 elements");
				}
				byte[] seed = Asn1OctetString.GetInstance(keySeq.GetObjectAt(0)).GetOctets();
				byte[] encoding = Asn1OctetString.GetInstance(keySeq.GetObjectAt(1)).GetOctets();
				CheckChoiceLength(seed, 64, mlkemParams.Name, "seed");
				MLKemPrivateKeyParameters mlkemPriv = new MLKemPrivateKeyParameters(mlkemParams, seed, pubParams);
				/*
				 * RFC 9935 8. When receiving a private key that contains both the seed and the expandedKey, the
				 * recipient SHOULD perform a seed consistency check to ensure that the sender properly generated
				 * the private key. [..] If the check is done and the seed and the expandedKey are not consistent,
				 * the recipient MUST reject the private key as malformed.
				 */
				byte[] expanded = mlkemPriv.GetEncoded();
				CheckChoiceLength(encoding, expanded.Length, mlkemParams.Name, "expandedKey");
				if (!Arrays.ConstantTimeAreEqual(expanded, encoding)) {
					throw new System.ArgumentException("inconsistent " + mlkemParams.Name + " private key");
				}
				return mlkemPriv;
			}
			throw new System.ArgumentException("invalid " + mlkemParams.Name + " private key");
		}
		else if (Utils.slhdsaParams.ContainsKey(algOID)) {
			SlhDsaParameters spParams = Utils.SlhdsaParamsLookup(algOID);
			Asn1OctetString slhdsaKey = Utils.ParseOctetString(keyInfo.PrivateKey, spParams.N * 4);
			return new SlhDsaPrivateKeyParameters(spParams, slhdsaKey.GetOctets());
		}
		else if (algOID.On(IIsoiecObjectIdentifiers.id_kem_cm)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			CmceParameters cmceParams = Utils.CmceParamsLookup(algOID);
			return new CmcePrivateKeyParameters(cmceParams, keyEnc);
		}
		else if (algOID.Equals(ICryptoProObjectIdentifiers.GostR3410x2001) || algOID.Equals(IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512) || algOID.Equals(IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256)) {
			Asn1Encodable algParameters = RequiredParameters(algId, "GOST R 34.10");
			// TODO[ecgost] The X962Parameters branch below is unreachable: this getInstance throws on a bare curve
			// OID before the size check runs, and any SEQUENCE that reaches the check is now 1..3 elements (the
			// parameters class rejects the rest). The provider's BCECGOST3410PrivateKey / BCECGOST3410_2012PrivateKey
			// emit and read exactly that bare-OID + ECPrivateKey form when built from an ECPrivateKeySpec, and
			// this factory cannot read it. Make the fallback live (parse GOST3410PublicKeyAlgParameters only when
			// the parameters are a SEQUENCE) so the provider decode paths can be consolidated onto this factory.
			Gost3410PublicKeyAlgParameters gostParams = Gost3410PublicKeyAlgParameters.GetInstance(algParameters);
			ECGost3410Parameters ecSpec = null;
			BigInteger d = null;
			Asn1Object p = algParameters.ToAsn1Object();
			if (p is Asn1Sequence && Asn1Sequence.GetInstance(p).Count >= 1 && Asn1Sequence.GetInstance(p).Count <= 3) {
				X9ECParameters ecP = ECGost3410NamedCurves.GetByOIDX9(gostParams.PublicKeyParamSet);
				ecSpec = new ECGost3410Parameters(new ECNamedDomainParameters(gostParams.PublicKeyParamSet, ecP), gostParams.PublicKeyParamSet, gostParams.DigestParamSet, gostParams.EncryptionParamSet);
				int privateKeyLength = keyInfo.PrivateKeyLength;
				if (privateKeyLength == 32 || privateKeyLength == 64) {
					d = new BigInteger(1, Arrays.Reverse(keyInfo.PrivateKey.GetOctets()));
				}
				else {
					Asn1Encodable privKey = keyInfo.ParsePrivateKey();
					if (privKey is DerInteger) {
						d = DerInteger.GetInstance(privKey).PositiveValue;
					}
					else {
						byte[] dVal = Arrays.Reverse(Asn1OctetString.GetInstance(privKey).GetOctets());
						d = new BigInteger(1, dVal);
					}
				}
			}
			else {
				X962Parameters @params = X962Parameters.GetInstance(algId.Parameters);
				if (@params.IsNamedCurve) {
					DerObjectIdentifier oid = DerObjectIdentifier.GetInstance(@params.Parameters);
					X9ECParameters ecP = ECNamedCurveTable.GetByOid(oid);
					ecSpec = new ECGost3410Parameters(new ECNamedDomainParameters(oid, ecP), gostParams.PublicKeyParamSet, gostParams.DigestParamSet, gostParams.EncryptionParamSet);
				}
				else if (@params.IsImplicitlyCA) {
					ecSpec = null;
				}
				else {
					X9ECParameters ecP = X9ECParameters.GetInstance(@params.Parameters);
					ecSpec = new ECGost3410Parameters(new ECNamedDomainParameters(algOID, ecP), gostParams.PublicKeyParamSet, gostParams.DigestParamSet, gostParams.EncryptionParamSet);
				}
				Asn1Encodable privKey = keyInfo.ParsePrivateKey();
				if (privKey is DerInteger) {
					DerInteger derD = DerInteger.GetInstance(privKey);
					d = derD.Value;
				}
				else {
					ECPrivateKey ec = ECPrivateKey.GetInstance(privKey);
					d = ec.Key;
				}
			}
			return new ECPrivateKeyParameters(d, new ECGost3410Parameters(ecSpec, gostParams.PublicKeyParamSet, gostParams.DigestParamSet, gostParams.EncryptionParamSet));
		}
		else {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("algorithm identifier in private key not recognised");
		}
	}

	/// <summary>
	/// Parse the privateKey OCTET STRING of an ML-DSA (RFC 9881 sec. 6) or ML-KEM (RFC 9935 sec. 6) PrivateKeyInfo,
	/// whose content is the DER of
	/// </summary>
	/// <remarks>
	/// <code>
	///   CHOICE { seed [0] OCTET STRING (SIZE (seedLength)), expandedKey OCTET STRING (SIZE (n)),
	///            both SEQUENCE { seed OCTET STRING (SIZE (seedLength)), expandedKey OCTET STRING (SIZE (n)) } }
	/// </code>
	/// The tag says which arm is present, so the seed arm is returned as the <see cref="Asn1TaggedObject"/> for the
	/// caller to check its length against, the expandedKey arm as an <see cref="Asn1OctetString"/> and both as an
	/// <see cref="Asn1Sequence"/>. Three pre-RFC forms, which the drafts this library followed before the RFCs were
	/// published produced, are still read and come back as an <see cref="Asn1OctetString"/> too: the raw seed as the
	/// OCTET STRING's content, the raw expanded key as its content, and the seed in an untagged inner OCTET STRING.
	/// <para>
	/// The raw forms are recognised by their length before anything is parsed. Their content is random, so it can
	/// begin with bytes that read as a tag and a length exactly covering the rest - about once in 2^24 for an
	/// expanded key - and only the length tells them apart reliably: no DER encoding of a CHOICE arm is as long as
	/// the raw seed or the raw expanded key.</para>
	/// </remarks>
	private static Asn1Object ParsePrivateKeyChoice(Asn1OctetString octStr, int seedLength, int expandedKeyLength, string algorithmName) {
		byte[] data = octStr.GetOctets();
		// pre-RFC: the raw seed or the raw expanded key as the content of the OCTET STRING
		if (data.Length == seedLength || data.Length == expandedKeyLength) {
			return octStr;
		}
		if (data.Length == 0 || Utils.IsRaw(data)) {
			// not a DER value, and neither raw form's length: returned for the key constructor to reject by its length
			return octStr;
		}
		// RFC form: the tag of the CHOICE arm, and nothing else, says which arm this is; any context-specific
		// tag is examined so that one other than [0] is reported as such
		if ((data[0] & 0xC0) == IBerTags.ContextSpecific) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(data);
			if (!tagged.HasContextTag(0)) {
				throw new System.ArgumentException("invalid " + algorithmName + " private key: unexpected tag");
			}
			return tagged;
		}
		// RFC form: expandedKey as an OCTET STRING or both as a SEQUENCE; an untagged OCTET STRING of the seed's
		// length is the pre-RFC form of the seed, a length no expandedKey can have
		Asn1Object obj = Utils.ParseData(data);
		if (obj is Asn1OctetString || obj is Asn1Sequence) {
			return obj;
		}
		throw new System.ArgumentException("invalid " + algorithmName + " private key");
	}

	// FIPS 204 sec. 4: the expanded private key is rho, K, tr, s1, s2 and t0, as MLDSAPrivateKeyParameters checks
	private static int MldsaExpandedKeyLength(MLDsaParameters @params) {
		MLDsaEngine eng = MLDsaEngine.GetInstance(@params, null);
		return 2 * MLDsaEngine.SeedBytes + MLDsaEngine.TrBytes + (eng.GetDilithiumL() + eng.GetDilithiumK()) * eng.GetDilithiumPolyEtaPackedBytes() + eng.GetDilithiumK() * MLDsaEngine.DilithiumPolyT0PackedBytes;
	}

	// FIPS 203 sec. 7.1: the decapsulation key is dk_PKE, ek, H(ek) and z, as MLKEMPrivateKeyParameters checks
	private static int MlkemExpandedKeyLength(MLKemParameters @params) {
		MLKemEngine eng = MLKemEngine.GetInstance(@params);
		return eng.IndCpaSecretKeyBytes + eng.IndCpaPublicKeyBytes + 2 * MLKemEngine.SymBytes;
	}

	private static void CheckChoiceLength(byte[] value, int expectedLength, string algorithmName, string @field) {
		if (value.Length != expectedLength) {
			throw new System.ArgumentException("invalid " + algorithmName + " private key: " + @field + " must be " + expectedLength + " bytes, not " + value.Length);
		}
	}

	// the algorithm parameters the key cannot be interpreted without
	private static Asn1Encodable RequiredParameters(AlgorithmIdentifier algId, string algorithmName) {
		Asn1Encodable parameters = algId.Parameters;
		if (parameters == null) {
			throw new System.ArgumentException(algorithmName + " private key requires algorithm parameters");
		}
		return parameters;
	}

	private static byte[] GetRawKey(PrivateKeyInfo keyInfo) {
		return Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
	}
}
