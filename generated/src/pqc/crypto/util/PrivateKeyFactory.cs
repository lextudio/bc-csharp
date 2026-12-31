namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AIMerParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerParameters;
using AIMerPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerPrivateKeyParameters;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BikeParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikeParameters;
using BikePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikePrivateKeyParameters;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DilithiumParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumParameters;
using DilithiumPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumPrivateKeyParameters;
using DilithiumPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumPublicKeyParameters;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using FaestParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestParameters;
using FaestPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestPrivateKeyParameters;
using FalconParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconParameters;
using FalconPrivateKey = Org.BouncyCastle.Pqc.Asn1.FalconPrivateKey;
using FalconPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconPrivateKeyParameters;
using HaetaeParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaeParameters;
using HaetaePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaePrivateKeyParameters;
using HawkParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkParameters;
using HawkPrivateKeyParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkPrivateKeyParameters;
using HqcParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcParameters;
using HqcPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcPrivateKeyParameters;
using MayoParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoParameters;
using MayoPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoPrivateKeyParameters;
using MqomParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomParameters;
using MqomPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomPrivateKeyParameters;
using NHPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Newhope.NHPrivateKeyParameters;
using NtruLPRimeParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimeParameters;
using NtruLPRimePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimePrivateKeyParameters;
using NtruParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruParameters;
using NtruPlusParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusParameters;
using NtruPlusPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusPrivateKeyParameters;
using NtruPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruPrivateKeyParameters;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using QruovParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovParameters;
using QruovPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovPrivateKeyParameters;
using SDitHParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHParameters;
using SDitHPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHPrivateKeyParameters;
using SNtruPrimeParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimeParameters;
using SNtruPrimePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimePrivateKeyParameters;
using SQIsignParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignParameters;
using SQIsignPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignPrivateKeyParameters;
using SaberParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberParameters;
using SaberPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberPrivateKeyParameters;
using SmaugTParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTParameters;
using SmaugTPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTPrivateKeyParameters;
using SnovaParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaParameters;
using SnovaPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaPrivateKeyParameters;
using Sphincs256KeyParams = Org.BouncyCastle.Pqc.Asn1.Sphincs256KeyParams;
using SphincsPlusParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusParameters;
using SphincsPlusPrivateKey = Org.BouncyCastle.Pqc.Asn1.SphincsPlusPrivateKey;
using SphincsPlusPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusPrivateKeyParameters;
using SphincsPlusPublicKey = Org.BouncyCastle.Pqc.Asn1.SphincsPlusPublicKey;
using SphincsPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sphincs.SphincsPrivateKeyParameters;
using UovParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovParameters;
using UovPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovPrivateKeyParameters;

/// <summary>Factory for creating private key objects from PKCS8 PrivateKeyInfo objects.</summary>
public partial class PrivateKeyFactory {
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
			throw new System.ArgumentException("keyInfo array null");
		}
		AlgorithmIdentifier algId = keyInfo.PrivateKeyAlgorithm;
		DerObjectIdentifier algOID = algId.Algorithm;
		if (algOID.Equals(IPqcObjectIdentifiers.sphincs256)) {
			return new SphincsPrivateKeyParameters(Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets(), Utils.Sphincs256LookupTreeAlgName(Sphincs256KeyParams.GetInstance(algId.Parameters)));
		}
		else if (algOID.Equals(IPqcObjectIdentifiers.newHope)) {
			return new NHPrivateKeyParameters(Convert(Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets()));
		}
		else if (Utils.sphincsPlusParams.ContainsKey(algOID)) {
			SphincsPlusParameters spParams = Utils.SphincsPlusParamsLookup(algOID);
			Asn1Encodable obj = keyInfo.ParsePrivateKey();
			if (obj is Asn1Sequence) {
				SphincsPlusPrivateKey spKey = SphincsPlusPrivateKey.GetInstance(obj);
				SphincsPlusPublicKey publicKey = spKey.PublicKey;
				return new SphincsPlusPrivateKeyParameters(spParams, spKey.Skseed, spKey.Skprf, publicKey.Pkseed, publicKey.Pkroot);
			}
			else {
				return new SphincsPlusPrivateKeyParameters(spParams, Asn1OctetString.GetInstance(obj).GetOctets());
			}
		}
		else if (Utils.saberParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			SaberParameters spParams = Utils.SaberParamsLookup(algOID);
			return new SaberPrivateKeyParameters(spParams, keyEnc);
		}
		else if (Utils.ntruParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			NtruParameters spParams = Utils.NtruParamsLookup(algOID);
			return new NtruPrivateKeyParameters(spParams, keyEnc);
		}
		else if (Utils.ntruprimeParams.ContainsKey(algOID)) {
			Asn1Sequence keyEnc = Asn1Sequence.GetInstance(keyInfo.ParsePrivateKey());
			NtruLPRimeParameters spParams = Utils.NtrulprimeParamsLookup(algOID);
			return new NtruLPRimePrivateKeyParameters(spParams, Asn1OctetString.GetInstance(keyEnc.GetObjectAt(0)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(1)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(2)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(3)).GetOctets());
		}
		else if (Utils.sntruprimeParams.ContainsKey(algOID)) {
			Asn1Sequence keyEnc = Asn1Sequence.GetInstance(keyInfo.ParsePrivateKey());
			SNtruPrimeParameters spParams = Utils.SntruprimeParamsLookup(algOID);
			return new SNtruPrimePrivateKeyParameters(spParams, Asn1OctetString.GetInstance(keyEnc.GetObjectAt(0)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(1)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(2)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(3)).GetOctets(), Asn1OctetString.GetInstance(keyEnc.GetObjectAt(4)).GetOctets());
		}
		else if (algOID.Equals(IBCObjectIdentifiers.dilithium2) || algOID.Equals(IBCObjectIdentifiers.dilithium3) || algOID.Equals(IBCObjectIdentifiers.dilithium5)) {
			Asn1Encodable keyObj = keyInfo.ParsePrivateKey();
			DilithiumParameters dilParams = Utils.DilithiumParamsLookup(algOID);
			if (keyObj is Asn1Sequence) {
				Asn1Sequence keyEnc = Asn1Sequence.GetInstance(keyObj);
				int version = DerInteger.GetInstance(keyEnc.GetObjectAt(0)).IntValueExact;
				if (version != 0) {
					throw new System.IO.IOException("unknown private key version: " + version);
				}
				if (keyInfo.PublicKeyData != null) {
					DilithiumPublicKeyParameters pubParams = PublicKeyFactory.DilithiumConverter.GetPublicKeyParams(dilParams, keyInfo.PublicKeyData);
					return new DilithiumPrivateKeyParameters(dilParams, DerBitString.GetInstance(keyEnc.GetObjectAt(1)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(2)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(3)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(4)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(5)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(6)).Octets, pubParams.GetT1());
					// encT1
				}
				else {
					return new DilithiumPrivateKeyParameters(dilParams, DerBitString.GetInstance(keyEnc.GetObjectAt(1)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(2)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(3)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(4)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(5)).Octets, DerBitString.GetInstance(keyEnc.GetObjectAt(6)).Octets, null);
				}
			}
			else if (keyObj is DerOctetString) {
				byte[] data = Asn1OctetString.GetInstance(keyObj).GetOctets();
				if (keyInfo.PublicKeyData != null) {
					DilithiumPublicKeyParameters pubParams = PublicKeyFactory.DilithiumConverter.GetPublicKeyParams(dilParams, keyInfo.PublicKeyData);
					return new DilithiumPrivateKeyParameters(dilParams, data, pubParams);
				}
				return new DilithiumPrivateKeyParameters(dilParams, data, null);
			}
			else {
				throw new System.IO.IOException("not supported");
			}
		}
		else if (algOID.Equals(IBCObjectIdentifiers.falcon_512) || algOID.Equals(IBCObjectIdentifiers.falcon_1024)) {
			FalconPrivateKey falconKey = FalconPrivateKey.GetInstance(keyInfo.ParsePrivateKey());
			FalconParameters falconParams = Utils.FalconParamsLookup(algOID);
			return new FalconPrivateKeyParameters(falconParams, falconKey.Getf(), falconKey.GetG(), falconKey.GetF(), falconKey.GetPublicKey().GetH());
		}
		else if (algOID.Equals(IBCObjectIdentifiers.old_falcon_512) || algOID.Equals(IBCObjectIdentifiers.old_falcon_1024)) {
			FalconPrivateKey falconKey = FalconPrivateKey.GetInstance(keyInfo.ParsePrivateKey());
			FalconParameters falconParams = Utils.FalconParamsLookup(algOID);
			return new FalconPrivateKeyParameters(falconParams, falconKey.Getf(), falconKey.GetG(), falconKey.GetF(), falconKey.GetPublicKey().GetH());
		}
		else if (Utils.bikeParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			BikeParameters bikeParams = Utils.BikeParamsLookup(algOID);
			// h0 and h1 of R_BYTE each, then sigma of L_BYTE
			if (keyEnc.Length != 2 * bikeParams.RByte + bikeParams.LByte) {
				throw new System.ArgumentException("'encoding' has invalid length");
			}
			byte[] h0 = Arrays.CopyOfRange(keyEnc, 0, bikeParams.RByte);
			byte[] h1 = Arrays.CopyOfRange(keyEnc, bikeParams.RByte, 2 * bikeParams.RByte);
			byte[] sigma = Arrays.CopyOfRange(keyEnc, 2 * bikeParams.RByte, keyEnc.Length);
			return new BikePrivateKeyParameters(bikeParams, h0, h1, sigma);
		}
		else if (Utils.hqcParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			HqcParameters hqcParams = Utils.HqcParamsLookup(algOID);
			return new HqcPrivateKeyParameters(hqcParams, keyEnc);
		}
		else if (IBCObjectIdentifiers.mayo_1_r3.Equals(algOID) || IBCObjectIdentifiers.mayo_2_r3.Equals(algOID) || IBCObjectIdentifiers.mayo_3_r3.Equals(algOID) || IBCObjectIdentifiers.mayo_5_r3.Equals(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			MayoParameters mayoParams = Utils.MayoParamsLookup(algOID);
			return new MayoPrivateKeyParameters(mayoParams, keyEnc);
		}
		else if (Utils.snovaParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			SnovaParameters snovaParams = Utils.SnovaParamsLookup(algOID);
			SnovaPrivateKeyParameters snovaPriv = new SnovaPrivateKeyParameters(snovaParams, keyEnc);
			// Signing takes the private key's hash of its public key on trust, so check it against the
			// public key the seeds give: a key whose seeds or hash are altered, or that is read under the
			// identifier of its twin (the set of the same lengths with the other public-key expansion),
			// would otherwise sign signatures that do not verify. Deriving the public key takes about as
			// long as generating a key pair.
			try {
				snovaPriv.GetPublicKeyParameters();
			}
			catch (System.InvalidOperationException e) {
				throw Exceptions.IllegalArgumentException("inconsistent " + snovaParams.Name + " private key", e);
			}
			return snovaPriv;
		}
		else if (Utils.hawkParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			HawkParameters hawkParams = Utils.HawkParamsLookup(algOID);
			return new HawkPrivateKeyParameters(hawkParams, keyEnc, 0, keyEnc.Length);
		}
		else if (Utils.mqomParams.ContainsKey(algOID)) {
			MqomParameters mqomParameters = Utils.MqomParamsLookup(algOID);
			return new MqomPrivateKeyParameters(mqomParameters, keyInfo.PrivateKey.GetOctets());
		}
		else if (Utils.uovParams.ContainsKey(algOID)) {
			UovParameters uovParameters = Utils.UovParamsLookup(algOID);
			return new UovPrivateKeyParameters(uovParameters, keyInfo.PrivateKey.GetOctets());
		}
		else if (Utils.sdithParams.ContainsKey(algOID)) {
			SDitHParameters sdithParameters = Utils.SdithParamsLookup(algOID);
			return new SDitHPrivateKeyParameters(sdithParameters, keyInfo.PrivateKey.GetOctets());
		}
		else if (Utils.ntruPlusParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			NtruPlusParameters ntruPlusParams = Utils.NtruPlusParamsLookup(algOID);
			return new NtruPlusPrivateKeyParameters(ntruPlusParams, keyEnc);
		}
		else if (Utils.aimerParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			AIMerParameters aimerParams = Utils.AimerParamsLookup(algOID);
			return new AIMerPrivateKeyParameters(aimerParams, keyEnc);
		}
		else if (Utils.smaugTParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			SmaugTParameters smaugTParams = Utils.SmaugTParamsLookup(algOID);
			return new SmaugTPrivateKeyParameters(smaugTParams, keyEnc);
		}
		else if (Utils.faestParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			FaestParameters faestParams = Utils.FaestParamsLookup(algOID);
			return new FaestPrivateKeyParameters(faestParams, keyEnc);
		}
		else if (Utils.qruovParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			QruovParameters qruovParams = Utils.QruovParamsLookup(algOID);
			return new QruovPrivateKeyParameters(qruovParams, keyEnc);
		}
		else if (Utils.sqisignParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			SQIsignParameters sqisignParams = Utils.SqisignParamsLookup(algOID);
			return new SQIsignPrivateKeyParameters(sqisignParams, keyEnc);
		}
		else if (Utils.haetaeParams.ContainsKey(algOID)) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
			HaetaeParameters haetaeParams = Utils.HaetaeParamsLookup(algOID);
			return new HaetaePrivateKeyParameters(haetaeParams, keyEnc);
		}
		else {
			throw new System.IO.IOException("algorithm identifier in private key not recognised: " + algOID);
		}
	}

	/// <summary>
	/// So it seems for the new PQC algorithms, there's a couple of approaches to what goes in the OCTET STRING
	/// and in this case there may also be SEQUENCE.
	/// </summary>
	private static Asn1Object ParsePrimitiveString(Asn1OctetString octStr, int expectedLength) {
		byte[] data = octStr.GetOctets();
		//
		// it's the right length for a RAW encoding, just return it.
		//
		if (data.Length == expectedLength) {
			return octStr;
		}
		//
		// possible internal OCTET STRING, possibly long form with or without the internal OCTET STRING
		// or possible SEQUENCE
		Asn1Encodable obj = Utils.ParseData(data);
		if (obj is Asn1OctetString) {
			return Asn1OctetString.GetInstance(obj);
		}
		if (obj is Asn1Sequence) {
			return Asn1Sequence.GetInstance(obj);
		}
		return octStr;
	}

	private static short[] Convert(byte[] octets) {
		short[] rv = new short[octets.Length / 2];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = Pack.LittleEndianToShort(octets, i * 2);
		}
		return rv;
	}
}
