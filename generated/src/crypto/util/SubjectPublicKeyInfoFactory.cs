namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CmcePublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePublicKeyParameters;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DsaParameter = Org.BouncyCastle.Asn1.X509.DsaParameter;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECGost3410Parameters = Org.BouncyCastle.Crypto.Parameters.ECGost3410Parameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using FrodoKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPublicKeyParameters;
using IEdECObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Edec.IEdECObjectIdentifiers;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPublicKey = Org.BouncyCastle.Asn1.Pkcs.RsaPublicKey;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;
using X962Parameters = Org.BouncyCastle.Asn1.X9.X962Parameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECPoint = Org.BouncyCastle.Asn1.X9.X9ECPoint;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;
using XWingPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingPublicKeyParameters;

/// <summary>Factory to create ASN.1 subject public key info objects from lightweight public keys.</summary>
public partial class SubjectPublicKeyInfoFactory {
	private SubjectPublicKeyInfoFactory() {
	}

	/// <summary>Create a SubjectPublicKeyInfo public key.</summary>
	/// <param name="publicKey">the key to be encoded into the info object.</param>
	/// <returns>a SubjectPublicKeyInfo representing the key.</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on an error encoding the key</remarks>
	public static SubjectPublicKeyInfo CreateSubjectPublicKeyInfo(AsymmetricKeyParameter publicKey) {
		// the two helpers below answer null for anything they do not handle, so they are asked
		// rather than tested for - encoding a key is the work this method exists to do, and doing
		// it once to decide whether it can be done and again to keep the answer would do it twice
		SubjectPublicKeyInfo keyInfo;
		if (publicKey is RsaKeyParameters) {
			RsaKeyParameters pub = (RsaKeyParameters)publicKey;
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IPkcsObjectIdentifiers.RsaEncryption, DerNull.Instance), new RsaPublicKey(pub.Modulus, pub.Exponent));
		}
		else if (publicKey is MLDsaPublicKeyParameters) {
			MLDsaPublicKeyParameters @params = (MLDsaPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MldsaOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is MLKemPublicKeyParameters) {
			MLKemPublicKeyParameters @params = (MLKemPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MlkemOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is CmcePublicKeyParameters) {
			CmcePublicKeyParameters @params = (CmcePublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.CmceOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is FrodoKemPublicKeyParameters) {
			FrodoKemPublicKeyParameters @params = (FrodoKemPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.FrodoKemOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is XWingPublicKeyParameters) {
			XWingPublicKeyParameters @params = (XWingPublicKeyParameters)publicKey;
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IBCObjectIdentifiers.xwing), @params.GetEncoded());
		}
		else if (publicKey is SlhDsaPublicKeyParameters) {
			SlhDsaPublicKeyParameters @params = (SlhDsaPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SlhdsaOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is DsaPublicKeyParameters) {
			DsaPublicKeyParameters pub = (DsaPublicKeyParameters)publicKey;
			DsaParameter @params = null;
			DsaParameters dsaParams = pub.Parameters;
			if (dsaParams != null) {
				@params = new DsaParameter(dsaParams.P, dsaParams.Q, dsaParams.G);
			}
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IX9ObjectIdentifiers.IdDsa, @params), new DerInteger(pub.Y));
		}
		else if (publicKey is ECPublicKeyParameters) {
			ECPublicKeyParameters pub = (ECPublicKeyParameters)publicKey;
			ECDomainParameters domainParams = pub.Parameters;
			Asn1Encodable @params;
			if (domainParams == null) {
				@params = new X962Parameters(DerNull.Instance);
				// Implicitly CA
			}
			else if (domainParams is ECGost3410Parameters) {
				ECGost3410Parameters gostParams = (ECGost3410Parameters)domainParams;
				BigInteger bX = pub.Q.AffineXCoord.ToBigInteger();
				BigInteger bY = pub.Q.AffineYCoord.ToBigInteger();
				AlgorithmIdentifier algID = ECGost3410Util.CreateAlgorithmIdentifier(gostParams);
				int fieldSize = ECGost3410Util.GetFieldElementEncodingLength(gostParams);
				byte[] encKey = new byte[2 * fieldSize];
				ExtractBytes(encKey, fieldSize, 0, bX);
				ExtractBytes(encKey, fieldSize, fieldSize, bY);
				try {
					return new SubjectPublicKeyInfo(algID, new DerOctetString(encKey));
				}
				catch (System.IO.IOException e) {
					return null;
				}
			}
			else if (domainParams is ECNamedDomainParameters) {
				@params = new X962Parameters(((ECNamedDomainParameters)domainParams).Name);
			}
			else {
				X9ECParameters ecP = new X9ECParameters(domainParams.Curve, new X9ECPoint(domainParams.G, false), domainParams.N, domainParams.H, domainParams.GetSeed());
				@params = new X962Parameters(ecP);
			}
			// TODO Support point compression
			byte[] pubKeyOctets = pub.Q.GetEncoded(false);
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IX9ObjectIdentifiers.IdECPublicKey, @params), pubKeyOctets);
		}
		else if (publicKey is X448PublicKeyParameters) {
			X448PublicKeyParameters key = (X448PublicKeyParameters)publicKey;
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_X448), key.GetEncoded());
		}
		else if (publicKey is X25519PublicKeyParameters) {
			X25519PublicKeyParameters key = (X25519PublicKeyParameters)publicKey;
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_X25519), key.GetEncoded());
		}
		else if (publicKey is Ed448PublicKeyParameters) {
			Ed448PublicKeyParameters key = (Ed448PublicKeyParameters)publicKey;
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed448), key.GetEncoded());
		}
		else if (publicKey is Ed25519PublicKeyParameters) {
			Ed25519PublicKeyParameters key = (Ed25519PublicKeyParameters)publicKey;
			return new SubjectPublicKeyInfo(new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed25519), key.GetEncoded());
		}
		else if ((keyInfo = LmsKeyUtil.CreateSubjectPublicKeyInfo(publicKey)) != null) {
			return keyInfo;
		}
		else if ((keyInfo = XmssKeyUtil.CreateSubjectPublicKeyInfo(publicKey)) != null) {
			return keyInfo;
		}
		else {
			throw new System.IO.IOException("key parameters not recognized");
		}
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
