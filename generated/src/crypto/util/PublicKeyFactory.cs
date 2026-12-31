namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CmceParameters = Org.BouncyCastle.Crypto.Parameters.CmceParameters;
using CmcePublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePublicKeyParameters;
using ICryptoProObjectIdentifiers = Org.BouncyCastle.Asn1.CryptoPro.ICryptoProObjectIdentifiers;
using DHParameter = Org.BouncyCastle.Asn1.Pkcs.DHParameter;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHPublicKey = Org.BouncyCastle.Asn1.X9.DHPublicKey;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using DHValidationParameters = Org.BouncyCastle.Crypto.Parameters.DHValidationParameters;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DomainParameters = Org.BouncyCastle.Asn1.X9.DomainParameters;
using DsaParameter = Org.BouncyCastle.Asn1.X509.DsaParameter;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using Dstu4145BinaryField = Org.BouncyCastle.Asn1.UA.Dstu4145BinaryField;
using Dstu4145ECBinary = Org.BouncyCastle.Asn1.UA.Dstu4145ECBinary;
using Dstu4145NamedCurves = Org.BouncyCastle.Asn1.UA.Dstu4145NamedCurves;
using Dstu4145Params = Org.BouncyCastle.Asn1.UA.Dstu4145Params;
using Dstu4145PointEncoder = Org.BouncyCastle.Asn1.UA.Dstu4145PointEncoder;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECGost3410NamedCurves = Org.BouncyCastle.Asn1.CryptoPro.ECGost3410NamedCurves;
using ECGost3410Parameters = Org.BouncyCastle.Crypto.Parameters.ECGost3410Parameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using ElGamalParameter = Org.BouncyCastle.Internal.Asn1.Oiw.ElGamalParameter;
using ElGamalParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalParameters;
using ElGamalPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPublicKeyParameters;
using F2mCurve = Org.BouncyCastle.Math.EC.F2mCurve;
using FrodoKemParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemParameters;
using FrodoKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPublicKeyParameters;
using Gost3410PublicKeyAlgParameters = Org.BouncyCastle.Asn1.CryptoPro.Gost3410PublicKeyAlgParameters;
using IEdECObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Edec.IEdECObjectIdentifiers;
using IIsaraObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Isara.IIsaraObjectIdentifiers;
using IIsoiecObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Iso.IIsoiecObjectIdentifiers;
using IOiwObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Oiw.IOiwObjectIdentifiers;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Rosstandart.IRosstandartObjectIdentifiers;
using IIanaObjectIdentifiers = Org.BouncyCastle.Asn1.Iana.IIanaObjectIdentifiers;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPublicKey = Org.BouncyCastle.Asn1.Pkcs.RsaPublicKey;
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using IUAObjectIdentifiers = Org.BouncyCastle.Asn1.UA.IUAObjectIdentifiers;
using ValidationParams = Org.BouncyCastle.Asn1.X9.ValidationParams;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;
using X962Parameters = Org.BouncyCastle.Asn1.X9.X962Parameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECPoint = Org.BouncyCastle.Asn1.X9.X9ECPoint;
using X9IntegerConverter = Org.BouncyCastle.Asn1.X9.X9IntegerConverter;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;
using XWingPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Xwing.XWingPublicKeyParameters;

/// <summary>
/// Factory to create asymmetric public key parameters for asymmetric ciphers from range of
/// ASN.1 encoded SubjectPublicKeyInfo objects.
/// </summary>
public partial class PublicKeyReader {
	private static Map<object, object> converters;

	/// <summary>Create a public key from a SubjectPublicKeyInfo encoding</summary>
	/// <param name="keyInfoData">the SubjectPublicKeyInfo encoding</param>
	/// <returns>the appropriate key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(byte[] keyInfoData) {
		if (keyInfoData == null) {
			throw new System.ArgumentException("keyInfoData array null");
		}
		if (keyInfoData.Length == 0) {
			throw new System.ArgumentException("keyInfoData array empty");
		}
		return CreateKey(SubjectPublicKeyInfo.GetInstance(Asn1Object.FromByteArray(keyInfoData)));
	}

	/// <summary>Create a public key from a SubjectPublicKeyInfo encoding read from a stream</summary>
	/// <param name="inStr">the stream to read the SubjectPublicKeyInfo encoding from</param>
	/// <returns>the appropriate key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(InputStream inStr) {
		return CreateKey(SubjectPublicKeyInfo.GetInstance((new Asn1InputStream(inStr)).ReadObject()));
	}

	/// <summary>Create a public key from the passed in SubjectPublicKeyInfo</summary>
	/// <param name="keyInfo">the SubjectPublicKeyInfo containing the key data</param>
	/// <returns>the appropriate key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(SubjectPublicKeyInfo keyInfo) {
		if (keyInfo == null) {
			throw new System.ArgumentException("keyInfo argument null");
		}
		return CreateKey(keyInfo, null);
	}

	/// <summary>Create a public key from the passed in SubjectPublicKeyInfo</summary>
	/// <param name="keyInfo">the SubjectPublicKeyInfo containing the key data</param>
	/// <param name="defaultParams">default parameters that might be needed.</param>
	/// <returns>the appropriate key parameter</returns>
	/// <remarks>Throws <c>IOException</c> on an error decoding the key</remarks>
	public static AsymmetricKeyParameter CreateKey(SubjectPublicKeyInfo keyInfo, object defaultParams) {
		if (keyInfo == null) {
			throw new System.ArgumentException("keyInfo argument null");
		}
		AlgorithmIdentifier algID = keyInfo.Algorithm;
		PublicKeyReader.SubjectPublicKeyInfoConverter converter = (PublicKeyReader.SubjectPublicKeyInfoConverter)converters.Get(algID.Algorithm);
		if (null == converter) {
			throw new System.IO.IOException("algorithm identifier in public key not recognised: " + algID.Algorithm);
		}
		return converter.GetPublicKeyParameters(keyInfo, defaultParams);
	}

	internal abstract partial class SubjectPublicKeyInfoConverter {
		internal abstract AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams);
	}

	internal partial class XmssConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			AsymmetricKeyParameter key = XmssKeyUtil.CreatePublicKey(keyInfo);
			// the helper answers null for a key it does not handle, and in the legacy Ant
			// distributions that excludes XMSS it is a stub that answers null for every key. Say so
			// here rather than handing the null back through createKey(), where it would surface as
			// an unrelated NullPointerException somewhere in the caller: before these six OIDs were
			// routed here they fell through to the same message below.
			if (key == null) {
				throw new System.IO.IOException("algorithm identifier in public key not recognised: " + keyInfo.Algorithm.Algorithm);
			}
			return key;
		}
	}

	internal partial class LmsConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return LmsKeyUtil.CreatePublicKey(keyInfo);
		}
	}

	// the algorithm parameters the key cannot be interpreted without
	private static Asn1Encodable RequiredParameters(SubjectPublicKeyInfo keyInfo, string algorithmName) {
		Asn1Encodable parameters = keyInfo.Algorithm.Parameters;
		if (parameters == null) {
			throw new System.ArgumentException(algorithmName + " public key requires algorithm parameters");
		}
		return parameters;
	}

	internal partial class RsaConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			RsaPublicKey pubKey = RsaPublicKey.GetInstance(keyInfo.ParsePublicKey());
			return new RsaKeyParameters(false, pubKey.GetModulus(), pubKey.GetPublicExponent());
		}
	}

	internal partial class DHPublicNumberConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			DHPublicKey dhPublicKey = DHPublicKey.GetInstance(keyInfo.ParsePublicKey());
			BigInteger y = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(dhPublicKey.Y);
			DomainParameters dhParams = DomainParameters.GetInstance(PublicKeyReader.RequiredParameters(keyInfo, "DH"));
			BigInteger p = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(dhParams.P);
			BigInteger g = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(dhParams.G);
			BigInteger q = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(dhParams.Q);
			BigInteger j = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(dhParams.J);
			DHValidationParameters validation = null;
			ValidationParams validationParams = dhParams.ValidationParams;
			if (validationParams != null) {
				validation = new DHValidationParameters(Org.BouncyCastle.Sharpen.NetTypes.ToBytes(validationParams.Seed), validationParams.PgenCounterObject.IntPositiveValueExact);
			}
			return new DHPublicKeyParameters(y, new DHParameters(p, g, q, j, validation));
		}
	}

	internal partial class DHAgreementConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			DHParameter @params = DHParameter.GetInstance(PublicKeyReader.RequiredParameters(keyInfo, "DH"));
			DerInteger derY = DerInteger.GetInstance(keyInfo.ParsePublicKey());
			BigInteger lVal = @params.L;
			int l = lVal == null ? 0 : lVal.IntValue();
			DHParameters dhParams = new DHParameters(@params.P, @params.G, null, l);
			return new DHPublicKeyParameters(derY.Value, dhParams);
		}
	}

	internal partial class ElGamalConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			ElGamalParameter @params = ElGamalParameter.GetInstance(PublicKeyReader.RequiredParameters(keyInfo, "ElGamal"));
			DerInteger derY = DerInteger.GetInstance(keyInfo.ParsePublicKey());
			return new ElGamalPublicKeyParameters(derY.Value, new ElGamalParameters(@params.P, @params.GetG()));
		}
	}

	internal partial class DsaConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			DerInteger derY = DerInteger.GetInstance(keyInfo.ParsePublicKey());
			Asn1Encodable de = keyInfo.Algorithm.Parameters;
			DsaParameters parameters = null;
			if (de != null) {
				DsaParameter @params = DsaParameter.GetInstance(de.ToAsn1Object());
				parameters = new DsaParameters(@params.P, @params.Q, @params.G);
			}
			return new DsaPublicKeyParameters(derY.Value, parameters);
		}
	}

	internal partial class ECConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			X962Parameters @params = X962Parameters.GetInstance(PublicKeyReader.RequiredParameters(keyInfo, "EC"));
			ECDomainParameters dParams;
			if (@params.IsNamedCurve) {
				DerObjectIdentifier oid = (DerObjectIdentifier)@params.Parameters;
				dParams = ECNamedDomainParameters.Lookup(oid);
			}
			else if (@params.IsImplicitlyCA) {
				dParams = (ECDomainParameters)defaultParams;
			}
			else {
				X9ECParameters x9 = X9ECParameters.GetInstance(@params.Parameters);
				dParams = new ECDomainParameters(x9);
			}
			DerBitString bits = keyInfo.PublicKey;
			byte[] data = bits.Bytes;
			Asn1OctetString key = new DerOctetString(data);
			//
			// extra octet string - the old extra embedded octet string
			//
			if (data[0] == 0x04 && (sbyte)data[1] == data.Length - 2 && (data[2] == 0x02 || data[2] == 0x03)) {
				int qLength = X9IntegerConverter.GetByteLength(dParams.Curve);
				if (qLength >= data.Length - 3) {
					try {
						key = (Asn1OctetString)Asn1Object.FromByteArray(data);
					}
					catch (System.IO.IOException ex) {
						throw new System.ArgumentException("error recovering public key");
					}
				}
			}
			X9ECPoint derQ = new X9ECPoint(dParams.Curve, key);
			return new ECPublicKeyParameters(derQ.Point, dParams);
		}
	}

	internal partial class Gost3410_2001Converter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			AlgorithmIdentifier algID = keyInfo.Algorithm;
			//            ASN1ObjectIdentifier algOid = algID.getAlgorithm();
			// TODO[ecgost] The provider's ecgost.BCECGOST3410PublicKey also accepts the parameters being a bare
			// publicKeyParamSet OID (no digestParamSet) here, where this getInstance throws. Accept that form
			// too, so the provider decode paths can be consolidated onto this factory.
			Gost3410PublicKeyAlgParameters gostParams = Gost3410PublicKeyAlgParameters.GetInstance(algID.Parameters);
			DerObjectIdentifier publicKeyParamSet = gostParams.PublicKeyParamSet;
			ECGost3410Parameters ecDomainParameters = new ECGost3410Parameters(new ECNamedDomainParameters(publicKeyParamSet, ECGost3410NamedCurves.GetByOIDX9(publicKeyParamSet)), publicKeyParamSet, gostParams.DigestParamSet, gostParams.EncryptionParamSet);
			Asn1OctetString key;
			try {
				key = (Asn1OctetString)keyInfo.ParsePublicKey();
			}
			catch (System.IO.IOException ex) {
				throw new System.ArgumentException("error recovering GOST3410_2001 public key");
			}
			int fieldSize = 32;
			int keySize = 2 * fieldSize;
			byte[] keyEnc = key.GetOctets();
			if (keyEnc.Length != keySize) {
				throw new System.ArgumentException("invalid length for GOST3410_2001 public key");
			}
			byte[] x9Encoding = new byte[1 + keySize];
			x9Encoding[0] = 0x04;
			for (int i = 1; i <= fieldSize; ++i) {
				x9Encoding[i] = keyEnc[fieldSize - i];
				x9Encoding[i + fieldSize] = keyEnc[keySize - i];
			}
			ECPoint q = ecDomainParameters.Curve.DecodePoint(x9Encoding);
			return new ECPublicKeyParameters(q, ecDomainParameters);
		}
	}

	internal partial class Gost3410_2012Converter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			AlgorithmIdentifier algID = keyInfo.Algorithm;
			DerObjectIdentifier algOid = algID.Algorithm;
			Gost3410PublicKeyAlgParameters gostParams = Gost3410PublicKeyAlgParameters.GetInstance(algID.Parameters);
			DerObjectIdentifier publicKeyParamSet = gostParams.PublicKeyParamSet;
			ECGost3410Parameters ecDomainParameters = new ECGost3410Parameters(new ECNamedDomainParameters(publicKeyParamSet, ECGost3410NamedCurves.GetByOIDX9(publicKeyParamSet)), publicKeyParamSet, gostParams.DigestParamSet, gostParams.EncryptionParamSet);
			Asn1OctetString key;
			try {
				key = (Asn1OctetString)keyInfo.ParsePublicKey();
			}
			catch (System.IO.IOException ex) {
				throw new System.ArgumentException("error recovering GOST3410_2012 public key");
			}
			int fieldSize = 32;
			if (algOid.Equals(IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512)) {
				fieldSize = 64;
			}
			int keySize = 2 * fieldSize;
			byte[] keyEnc = key.GetOctets();
			if (keyEnc.Length != keySize) {
				throw new System.ArgumentException("invalid length for GOST3410_2012 public key");
			}
			byte[] x9Encoding = new byte[1 + keySize];
			x9Encoding[0] = 0x04;
			for (int i = 1; i <= fieldSize; ++i) {
				x9Encoding[i] = keyEnc[fieldSize - i];
				x9Encoding[i + fieldSize] = keyEnc[keySize - i];
			}
			ECPoint q = ecDomainParameters.Curve.DecodePoint(x9Encoding);
			return new ECPublicKeyParameters(q, ecDomainParameters);
		}
	}

	internal partial class DstuConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			AlgorithmIdentifier algID = keyInfo.Algorithm;
			DerObjectIdentifier algOid = algID.Algorithm;
			Dstu4145Params dstuParams = Dstu4145Params.GetInstance(algID.Parameters);
			Asn1OctetString key;
			try {
				key = (Asn1OctetString)keyInfo.ParsePublicKey();
			}
			catch (System.IO.IOException ex) {
				throw new System.ArgumentException("error recovering DSTU public key");
			}
			byte[] keyEnc = Arrays.Clone(key.GetOctets());
			if (algOid.Equals(IUAObjectIdentifiers.dstu4145le)) {
				ReverseBytes(keyEnc);
			}
			ECDomainParameters ecDomain;
			if (dstuParams.IsNamedCurve) {
				ecDomain = Dstu4145NamedCurves.GetByOid(dstuParams.NamedCurve);
			}
			else {
				Dstu4145ECBinary binary = dstuParams.ECBinary;
				byte[] b_bytes = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(binary.B);
				if (algOid.Equals(IUAObjectIdentifiers.dstu4145le)) {
					ReverseBytes(b_bytes);
				}
				BigInteger b = new BigInteger(1, b_bytes);
				Dstu4145BinaryField @field = binary.Field;
				ECCurve curve = new F2mCurve(@field.M, @field.K1, @field.K2, @field.K3, Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(binary.A), b, null, null);
				byte[] g_bytes = binary.G;
				if (algOid.Equals(IUAObjectIdentifiers.dstu4145le)) {
					ReverseBytes(g_bytes);
				}
				ECPoint g = Dstu4145PointEncoder.DecodePoint(curve, g_bytes);
				ecDomain = new ECDomainParameters(curve, g, Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(binary.N));
			}
			ECPoint q = Dstu4145PointEncoder.DecodePoint(ecDomain.Curve, keyEnc);
			return new ECPublicKeyParameters(q, ecDomain);
		}

		internal void ReverseBytes(byte[] bytes) {
			byte tmp;
			for (int i = 0; i < bytes.Length / 2; i++) {
				tmp = bytes[i];
				bytes[i] = bytes[bytes.Length - 1 - i];
				bytes[bytes.Length - 1 - i] = tmp;
			}
		}
	}

	internal partial class X25519Converter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new X25519PublicKeyParameters(PublicKeyReader.GetRawKey(keyInfo, defaultParams));
		}
	}

	internal partial class X448Converter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new X448PublicKeyParameters(PublicKeyReader.GetRawKey(keyInfo, defaultParams));
		}
	}

	internal partial class Ed25519Converter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new Ed25519PublicKeyParameters(PublicKeyReader.GetRawKey(keyInfo, defaultParams));
		}
	}

	internal partial class Ed448Converter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new Ed448PublicKeyParameters(PublicKeyReader.GetRawKey(keyInfo, defaultParams));
		}
	}

	internal partial class MLDsaConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			MLDsaParameters dilithiumParams = Utils.MldsaParamsLookup(keyInfo.Algorithm.Algorithm);
			return GetPublicKeyParams(dilithiumParams, keyInfo.PublicKey);
		}

		internal static MLDsaPublicKeyParameters GetPublicKeyParams(MLDsaParameters mlDsaParams, DerBitString publicKeyData) {
			try {
				Asn1Object obj = Asn1Object.FromByteArray(publicKeyData.Octets);
				if (obj is Asn1Sequence) {
					Asn1Sequence keySeq = Asn1Sequence.GetInstance(obj);
					return new MLDsaPublicKeyParameters(mlDsaParams, Asn1OctetString.GetInstance(keySeq.GetObjectAt(0)).GetOctets(), Asn1OctetString.GetInstance(keySeq.GetObjectAt(1)).GetOctets());
				}
				else {
					byte[] encKey = Asn1OctetString.GetInstance(obj).GetOctets();
					return new MLDsaPublicKeyParameters(mlDsaParams, encKey);
				}
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				// we're a raw encoding
				return new MLDsaPublicKeyParameters(mlDsaParams, publicKeyData.Octets);
			}
		}
	}

	internal partial class CmceConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			CmceParameters parameters = Utils.CmceParamsLookup(keyInfo.Algorithm.Algorithm);
			// we're a raw encoding
			return new CmcePublicKeyParameters(parameters, keyInfo.PublicKey.Octets);
		}
	}

	internal partial class MLKemConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			MLKemParameters parameters = Utils.MlkemParamsLookup(keyInfo.Algorithm.Algorithm);
			// we're a raw encoding
			return new MLKemPublicKeyParameters(parameters, keyInfo.PublicKey.Octets);
		}

		internal static MLKemPublicKeyParameters GetPublicKeyParams(MLKemParameters parameters, DerBitString publicKeyData) {
			try {
				Asn1Object obj = Asn1Object.FromByteArray(publicKeyData.Octets);
				if (obj is Asn1Sequence) {
					Asn1Sequence keySeq = Asn1Sequence.GetInstance(obj);
					return new MLKemPublicKeyParameters(parameters, Asn1OctetString.GetInstance(keySeq.GetObjectAt(0)).GetOctets(), Asn1OctetString.GetInstance(keySeq.GetObjectAt(1)).GetOctets());
				}
				else {
					byte[] encKey = Asn1OctetString.GetInstance(obj).GetOctets();
					return new MLKemPublicKeyParameters(parameters, encKey);
				}
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				// we're a raw encoding
				return new MLKemPublicKeyParameters(parameters, publicKeyData.Octets);
			}
		}
	}

	internal partial class FrodoKemConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			FrodoKemParameters parameters = Utils.FrodoKemParamsLookup(keyInfo.Algorithm.Algorithm);
			// we're a raw encoding
			return new FrodoKemPublicKeyParameters(parameters, keyInfo.PublicKey.Octets);
		}
	}

	/// <summary>
	/// draft-connolly-cfrg-xwing-kem 5.8.1: the subjectPublicKey holds the raw encapsulation key, parameters absent.
	/// </summary>
	internal partial class XWingConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new XWingPublicKeyParameters(keyInfo.PublicKey.Octets);
		}
	}

	internal partial class SlhDsaConverter : PublicKeyReader.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			try {
				byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
				SlhDsaParameters spParams = Utils.SlhdsaParamsLookup(keyInfo.Algorithm.Algorithm);
				return new SlhDsaPublicKeyParameters(spParams, Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length));
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				byte[] keyEnc = keyInfo.PublicKey.Octets;
				SlhDsaParameters spParams = Utils.SlhdsaParamsLookup(keyInfo.Algorithm.Algorithm);
				return new SlhDsaPublicKeyParameters(spParams, keyEnc);
			}
		}
	}

	private static byte[] GetRawKey(SubjectPublicKeyInfo keyInfo, object defaultParams) {
		/*
		 * TODO[RFC 8422]
		 * - Require defaultParams == null?
		 * - Require keyInfo.getAlgorithm().getParameters() == null?
		 */
		return keyInfo.PublicKey.Octets;
	}

	static PublicKeyReader() {
		converters = new HashMap<object, object>();
		{
			converters.Put(IPkcsObjectIdentifiers.RsaEncryption, new PublicKeyReader.RsaConverter());
			converters.Put(IPkcsObjectIdentifiers.IdRsassaPss, new PublicKeyReader.RsaConverter());
			converters.Put(IX509ObjectIdentifiers.IdEARsa, new PublicKeyReader.RsaConverter());
			converters.Put(IX9ObjectIdentifiers.DHPublicNumber, new PublicKeyReader.DHPublicNumberConverter());
			converters.Put(IPkcsObjectIdentifiers.DhKeyAgreement, new PublicKeyReader.DHAgreementConverter());
			converters.Put(IX9ObjectIdentifiers.IdDsa, new PublicKeyReader.DsaConverter());
			converters.Put(IOiwObjectIdentifiers.dsaWithSHA1, new PublicKeyReader.DsaConverter());
			converters.Put(IOiwObjectIdentifiers.elGamalAlgorithm, new PublicKeyReader.ElGamalConverter());
			/*
			 * TODO id-ecDH (SECObjectIdentifiers.ecdh) and/or id-ecMQV (SECObjectIdentifiers.ecmqv) could be supported if
			 * we could properly restrict usage of the resulting key.
			 */
			converters.Put(IX9ObjectIdentifiers.IdECPublicKey, new PublicKeyReader.ECConverter());
			converters.Put(ICryptoProObjectIdentifiers.GostR3410x2001, new PublicKeyReader.Gost3410_2001Converter());
			converters.Put(IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256, new PublicKeyReader.Gost3410_2012Converter());
			converters.Put(IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512, new PublicKeyReader.Gost3410_2012Converter());
			converters.Put(IUAObjectIdentifiers.dstu4145be, new PublicKeyReader.DstuConverter());
			converters.Put(IUAObjectIdentifiers.dstu4145le, new PublicKeyReader.DstuConverter());
			converters.Put(IEdECObjectIdentifiers.id_X25519, new PublicKeyReader.X25519Converter());
			converters.Put(IEdECObjectIdentifiers.id_X448, new PublicKeyReader.X448Converter());
			converters.Put(IEdECObjectIdentifiers.id_Ed25519, new PublicKeyReader.Ed25519Converter());
			converters.Put(IEdECObjectIdentifiers.id_Ed448, new PublicKeyReader.Ed448Converter());
			converters.Put(INistObjectIdentifiers.id_ml_dsa_44, new PublicKeyReader.MLDsaConverter());
			converters.Put(INistObjectIdentifiers.id_ml_dsa_65, new PublicKeyReader.MLDsaConverter());
			converters.Put(INistObjectIdentifiers.id_ml_dsa_87, new PublicKeyReader.MLDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, new PublicKeyReader.MLDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, new PublicKeyReader.MLDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, new PublicKeyReader.MLDsaConverter());
			converters.Put(INistObjectIdentifiers.id_alg_ml_kem_512, new PublicKeyReader.MLKemConverter());
			converters.Put(INistObjectIdentifiers.id_alg_ml_kem_768, new PublicKeyReader.MLKemConverter());
			converters.Put(INistObjectIdentifiers.id_alg_ml_kem_1024, new PublicKeyReader.MLKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.frodokem976_shake, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.frodokem1344_shake, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.efrodokem976_shake, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.efrodokem1344_shake, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.frodokem976_aes, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.frodokem1344_aes, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.efrodokem976_aes, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IIsoiecObjectIdentifiers.efrodokem1344_aes, new PublicKeyReader.FrodoKemConverter());
			converters.Put(IBCObjectIdentifiers.xwing, new PublicKeyReader.XWingConverter());
			converters.Put(IPkcsObjectIdentifiers.IdAlgHssLmsHashsig, new PublicKeyReader.LmsConverter());
			converters.Put(IPqcObjectIdentifiers.xmss, new PublicKeyReader.XmssConverter());
			converters.Put(IPqcObjectIdentifiers.xmss_mt, new PublicKeyReader.XmssConverter());
			converters.Put(IIsaraObjectIdentifiers.id_alg_xmss, new PublicKeyReader.XmssConverter());
			converters.Put(IIsaraObjectIdentifiers.id_alg_xmssmt, new PublicKeyReader.XmssConverter());
			converters.Put(IIanaObjectIdentifiers.id_alg_xmss_hashsig, new PublicKeyReader.XmssConverter());
			converters.Put(IIanaObjectIdentifiers.id_alg_xmssmt_hashsig, new PublicKeyReader.XmssConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_sha2_128s, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_sha2_128f, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_sha2_192s, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_sha2_192f, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_sha2_256s, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_sha2_256f, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_shake_128s, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_shake_128f, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_shake_192s, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_shake_192f, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_shake_256s, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_slh_dsa_shake_256f, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_128s_with_sha256, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_128f_with_sha256, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_192s_with_sha512, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_192f_with_sha512, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_256s_with_sha512, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_sha2_256f_with_sha512, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_128s_with_shake128, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_128f_with_shake128, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_192s_with_shake256, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_192f_with_shake256, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_256s_with_shake256, new PublicKeyReader.SlhDsaConverter());
			converters.Put(INistObjectIdentifiers.id_hash_slh_dsa_shake_256f_with_shake256, new PublicKeyReader.SlhDsaConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece460896, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece460896f, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece460896pc, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece460896pcf, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6688128, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6688128f, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6688128pc, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6688128pcf, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6960119, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6960119f, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6960119pc, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece6960119pcf, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece8192128, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece8192128f, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece8192128pc, new PublicKeyReader.CmceConverter());
			converters.Put(IIsoiecObjectIdentifiers.mceliece8192128pcf, new PublicKeyReader.CmceConverter());
		}
	}
}
