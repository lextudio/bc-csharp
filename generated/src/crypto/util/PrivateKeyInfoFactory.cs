namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CmcePrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePrivateKeyParameters;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DsaParameter = Org.BouncyCastle.Asn1.X509.DsaParameter;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECGost3410Parameters = Org.BouncyCastle.Crypto.Parameters.ECGost3410Parameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKey = Org.BouncyCastle.Asn1.Sec.ECPrivateKey;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using FrodoKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPrivateKeyParameters;
using IEdECObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Edec.IEdECObjectIdentifiers;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using RsaPrivateKey = Org.BouncyCastle.Asn1.Pkcs.RsaPrivateKey;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;
using X962Parameters = Org.BouncyCastle.Asn1.X9.X962Parameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECPoint = Org.BouncyCastle.Asn1.X9.X9ECPoint;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;
using XWingPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingPrivateKeyParameters;

/// <summary>Factory to create ASN.1 private key info objects from lightweight private keys.</summary>
public partial class PrivateKeyInfoFactory {
	private PrivateKeyInfoFactory() {
	}

	/// <summary>Create a PrivateKeyInfo representation of a private key.</summary>
	/// <param name="privateKey">the key to be encoded into the info object.</param>
	/// <returns>the appropriate PrivateKeyInfo</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on an error encoding the key</remarks>
	public static PrivateKeyInfo CreatePrivateKeyInfo(AsymmetricKeyParameter privateKey) {
		return CreatePrivateKeyInfo(privateKey, null);
	}

	/// <summary>Create a PrivateKeyInfo representation of a private key with attributes.</summary>
	/// <param name="privateKey">the key to be encoded into the info object.</param>
	/// <param name="attributes">the set of attributes to be included.</param>
	/// <returns>the appropriate PrivateKeyInfo</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on an error encoding the key</remarks>
	public static PrivateKeyInfo CreatePrivateKeyInfo(AsymmetricKeyParameter privateKey, Asn1Set attributes) {
		// the two helpers below answer null for anything they do not handle, so they are asked
		// rather than tested for - encoding a key is the work this method exists to do, and doing
		// it once to decide whether it can be done and again to keep the answer would do it twice
		PrivateKeyInfo keyInfo;
		if (privateKey is RsaKeyParameters) {
			RsaPrivateCrtKeyParameters priv = (RsaPrivateCrtKeyParameters)privateKey;
			return new PrivateKeyInfo(new AlgorithmIdentifier(IPkcsObjectIdentifiers.RsaEncryption, DerNull.Instance), new RsaPrivateKey(priv.Modulus, priv.PublicExponent, priv.Exponent, priv.P, priv.Q, priv.DP, priv.DQ, priv.QInv), attributes);
		}
		else if (privateKey is DsaPrivateKeyParameters) {
			DsaPrivateKeyParameters priv = (DsaPrivateKeyParameters)privateKey;
			DsaParameters @params = priv.Parameters;
			return new PrivateKeyInfo(new AlgorithmIdentifier(IX9ObjectIdentifiers.IdDsa, new DsaParameter(@params.P, @params.Q, @params.G)), new DerInteger(priv.X), attributes);
		}
		else if (privateKey is ECPrivateKeyParameters) {
			ECPrivateKeyParameters priv = (ECPrivateKeyParameters)privateKey;
			ECDomainParameters domainParams = priv.Parameters;
			Asn1Encodable @params;
			int orderBitLength;
			if (domainParams == null) {
				@params = new X962Parameters(DerNull.Instance);
				// Implicitly CA
				orderBitLength = priv.D.BitLength();
				// TODO: this is as good as currently available, must be a better way...
			}
			else if (domainParams is ECGost3410Parameters) {
				ECGost3410Parameters gostParams = (ECGost3410Parameters)domainParams;
				AlgorithmIdentifier algID = ECGost3410Util.CreateAlgorithmIdentifier(gostParams);
				int size = ECGost3410Util.GetFieldElementEncodingLength(gostParams);
				byte[] encKey = new byte[size];
				ExtractBytes(encKey, size, 0, priv.D);
				return new PrivateKeyInfo(algID, new DerOctetString(encKey), attributes);
			}
			else if (domainParams is ECNamedDomainParameters) {
				@params = new X962Parameters(((ECNamedDomainParameters)domainParams).Name);
				orderBitLength = domainParams.N.BitLength();
			}
			else {
				X9ECParameters ecP = new X9ECParameters(domainParams.Curve, new X9ECPoint(domainParams.G, false), domainParams.N, domainParams.H, domainParams.GetSeed());
				@params = new X962Parameters(ecP);
				orderBitLength = domainParams.N.BitLength();
			}
			ECPoint q = (new FixedPointCombMultiplier()).Multiply(domainParams.G, priv.D);
			// TODO Support point compression
			DerBitString publicKey = new DerBitString(q.GetEncoded(false));
			return new PrivateKeyInfo(new AlgorithmIdentifier(IX9ObjectIdentifiers.IdECPublicKey, @params), new ECPrivateKey(orderBitLength, priv.D, publicKey, @params), attributes);
		}
		else if (privateKey is MLDsaPrivateKeyParameters) {
			MLDsaPrivateKeyParameters @params = (MLDsaPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MldsaOidLookup(@params.Parameters));
			if (((int)@params.PreferredFormat) == MLDsaPrivateKeyParameters.SeedOnly) {
				return new PrivateKeyInfo(algorithmIdentifier, new DerTaggedObject(false, 0, new DerOctetString(@params.GetSeed())), attributes);
			}
			else if (((int)@params.PreferredFormat) == MLDsaPrivateKeyParameters.ExpandedKey) {
				return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.GetEncoded()), attributes);
			}
			return new PrivateKeyInfo(algorithmIdentifier, GetBasicPQCEncoding(@params.GetSeed(), @params.GetEncoded()), attributes);
		}
		else if (privateKey is MLKemPrivateKeyParameters) {
			MLKemPrivateKeyParameters @params = (MLKemPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MlkemOidLookup(@params.Parameters));
			if (((int)@params.PreferredFormat) == MLKemPrivateKeyParameters.SEED_ONLY) {
				return new PrivateKeyInfo(algorithmIdentifier, new DerTaggedObject(false, 0, new DerOctetString(@params.GetSeed())), attributes);
			}
			else if (((int)@params.PreferredFormat) == MLKemPrivateKeyParameters.EXPANDED_KEY) {
				return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.GetEncoded()), attributes);
			}
			return new PrivateKeyInfo(algorithmIdentifier, GetBasicPQCEncoding(@params.GetSeed(), @params.GetEncoded()), attributes);
		}
		else if ((keyInfo = LmsKeyUtil.CreatePrivateKeyInfo(privateKey, attributes)) != null) {
			return keyInfo;
		}
		else if ((keyInfo = XmssKeyUtil.CreatePrivateKeyInfo(privateKey, attributes)) != null) {
			return keyInfo;
		}
		else if (privateKey is CmcePrivateKeyParameters) {
			CmcePrivateKeyParameters @params = (CmcePrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.CmceOidLookup(@params.GetParameters()));
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.GetEncoded()), attributes);
		}
		else if (privateKey is FrodoKemPrivateKeyParameters) {
			FrodoKemPrivateKeyParameters @params = (FrodoKemPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.FrodoKemOidLookup(@params.GetParameters()));
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.GetEncoded()), attributes);
		}
		else if (privateKey is XWingPrivateKeyParameters) {
			XWingPrivateKeyParameters @params = (XWingPrivateKeyParameters)privateKey;
			// draft-connolly-cfrg-xwing-kem 5.8.2: the raw seed, publicKey absent
			return new PrivateKeyInfo(new AlgorithmIdentifier(IBCObjectIdentifiers.xwing), @params.GetSeed(), attributes);
		}
		else if (privateKey is SlhDsaPrivateKeyParameters) {
			SlhDsaPrivateKeyParameters @params = (SlhDsaPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SlhdsaOidLookup(@params.Parameters));
			return new PrivateKeyInfo(algorithmIdentifier, @params.GetEncoded(), attributes);
		}
		else if (privateKey is X448PrivateKeyParameters) {
			X448PrivateKeyParameters key = (X448PrivateKeyParameters)privateKey;
			return new PrivateKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_X448), new DerOctetString(key.GetEncoded()), attributes, key.GeneratePublicKey().GetEncoded());
		}
		else if (privateKey is X25519PrivateKeyParameters) {
			X25519PrivateKeyParameters key = (X25519PrivateKeyParameters)privateKey;
			return new PrivateKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_X25519), new DerOctetString(key.GetEncoded()), attributes, key.GeneratePublicKey().GetEncoded());
		}
		else if (privateKey is Ed448PrivateKeyParameters) {
			Ed448PrivateKeyParameters key = (Ed448PrivateKeyParameters)privateKey;
			return new PrivateKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed448), new DerOctetString(key.GetEncoded()), attributes, key.GeneratePublicKey().GetEncoded());
		}
		else if (privateKey is Ed25519PrivateKeyParameters) {
			Ed25519PrivateKeyParameters key = (Ed25519PrivateKeyParameters)privateKey;
			return new PrivateKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed25519), new DerOctetString(key.GetEncoded()), attributes, key.GeneratePublicKey().GetEncoded());
		}
		else {
			throw new System.IO.IOException("key parameters not recognized");
		}
	}

	private static Asn1Sequence GetBasicPQCEncoding(byte[] seed, byte[] expanded) {
		return new DerSequence(new DerOctetString(seed), new DerOctetString(expanded));
	}

	private static void ExtractBytes(byte[] encKey, int size, int offSet, BigInteger bI) {
		byte[] val = bI.ToByteArray();
		if (val.Length < size) {
			byte[] tmp = new byte[size];
			JavaSystem.Arraycopy(val, 0, tmp, tmp.Length - val.Length, val.Length);
			val = tmp;
		}
		for (int i = 0; i != size; i++) {
			encKey[offSet + i] = val[val.Length - 1 - i];
		}
	}
}
