namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AIMerParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerParameters;
using AIMerPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerPublicKeyParameters;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IBCObjectIdentifiers = Org.BouncyCastle.Asn1.BC.IBCObjectIdentifiers;
using BikeParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikeParameters;
using BikePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikePublicKeyParameters;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DilithiumParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumParameters;
using DilithiumPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumPublicKeyParameters;
using FaestParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestParameters;
using FaestPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestPublicKeyParameters;
using FalconParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconParameters;
using FalconPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconPublicKeyParameters;
using HaetaeParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaeParameters;
using HaetaePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaePublicKeyParameters;
using HawkParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkParameters;
using HawkPublicKeyParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkPublicKeyParameters;
using HqcParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcParameters;
using HqcPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcPublicKeyParameters;
using LegacyRoundOids = Org.BouncyCastle.Internal.Asn1.Bc.LegacyRoundOids;
using MayoParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoParameters;
using MayoPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoPublicKeyParameters;
using MqomParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomParameters;
using MqomPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomPublicKeyParameters;
using NHPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Newhope.NHPublicKeyParameters;
using NtruLPRimeParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimeParameters;
using NtruLPRimePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimePublicKeyParameters;
using NtruParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruParameters;
using NtruPlusParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusParameters;
using NtruPlusPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusPublicKeyParameters;
using NtruPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruPublicKeyParameters;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using QruovParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovParameters;
using QruovPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovPublicKeyParameters;
using SDitHParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHParameters;
using SDitHPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHPublicKeyParameters;
using SNtruPrimeParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimeParameters;
using SNtruPrimePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimePublicKeyParameters;
using SQIsignParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignParameters;
using SQIsignPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignPublicKeyParameters;
using SaberParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberParameters;
using SaberPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberPublicKeyParameters;
using SmaugTParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTParameters;
using SmaugTPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTPublicKeyParameters;
using SnovaParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaParameters;
using SnovaPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaPublicKeyParameters;
using Sphincs256KeyParams = Org.BouncyCastle.Pqc.Asn1.Sphincs256KeyParams;
using SphincsPlusParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusParameters;
using SphincsPlusPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusPublicKeyParameters;
using SphincsPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sphincs.SphincsPublicKeyParameters;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using UovParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovParameters;
using UovPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovPublicKeyParameters;

/// <summary>
/// Factory to create asymmetric public key parameters for asymmetric ciphers from range of
/// ASN.1 encoded SubjectPublicKeyInfo objects.
/// </summary>
public partial class PublicKeyFactory {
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
		AlgorithmIdentifier algId = keyInfo.Algorithm;
		PublicKeyFactory.SubjectPublicKeyInfoConverter converter = (PublicKeyFactory.SubjectPublicKeyInfoConverter)converters.Get(algId.Algorithm);
		if (converter != null) {
			return converter.GetPublicKeyParameters(keyInfo, defaultParams);
		}
		else {
			throw new System.IO.IOException("algorithm identifier in public key not recognised: " + algId.Algorithm);
		}
	}

	internal abstract partial class SubjectPublicKeyInfoConverter {
		internal abstract AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams);
	}

	internal partial class SphincsConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new SphincsPublicKeyParameters(keyInfo.PublicKey.Bytes, Utils.Sphincs256LookupTreeAlgName(Sphincs256KeyParams.GetInstance(keyInfo.Algorithm.Parameters)));
		}
	}

	internal partial class NHConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			return new NHPublicKeyParameters(keyInfo.PublicKey.Bytes);
		}
	}

	internal partial class SphincsPlusConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			DerObjectIdentifier algOID = keyInfo.Algorithm.Algorithm;
			SphincsPlusParameters spParams = Utils.SphincsPlusParamsLookup(algOID);
			if (spParams == null) {
				throw new System.IO.IOException("algorithm identifier in public key not recognised: " + algOID);
			}
			try {
				byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
				return new SphincsPlusPublicKeyParameters(spParams, Arrays.CopyOfRange(keyEnc, 4, keyEnc.Length));
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				byte[] keyEnc = keyInfo.PublicKey.Octets;
				return new SphincsPlusPublicKeyParameters(spParams, keyEnc);
			}
		}
	}

	internal partial class SaberConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(Asn1Sequence.GetInstance(keyInfo.ParsePublicKey()).GetObjectAt(0)).GetOctets();
			SaberParameters saberParams = Utils.SaberParamsLookup(keyInfo.Algorithm.Algorithm);
			return new SaberPublicKeyParameters(saberParams, keyEnc);
		}
	}

	internal partial class NtruConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			NtruParameters ntruParams = Utils.NtruParamsLookup(keyInfo.Algorithm.Algorithm);
			byte[] keyEnc = keyInfo.PublicKey.Octets;
			// the raw key, as written, is tried first: its leading bytes can read as an OCTET STRING header
			// covering the rest, so only a length other than the raw key's says the key is wrapped
			try {
				return new NtruPublicKeyParameters(ntruParams, keyEnc);
			}
			catch (System.ArgumentException e) {
				Asn1Object obj;
				try {
					obj = Asn1Object.FromByteArray(keyEnc);
				}
				catch (System.IO.IOException ex) {
					throw e;
				}
				if (!(obj is Asn1OctetString)) {
					throw e;
				}
				return new NtruPublicKeyParameters(ntruParams, Asn1OctetString.GetInstance(obj).GetOctets());
			}
		}
	}

	internal partial class FalconConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = keyInfo.PublicKey.Octets;
			//            FalconPublicKey falconPublicKey = FalconPublicKey.getInstance(keyInfo.parsePublicKey());
			FalconParameters falconParams = Utils.FalconParamsLookup(keyInfo.Algorithm.Algorithm);
			return new FalconPublicKeyParameters(falconParams, Arrays.CopyOfRange(keyEnc, 1, keyEnc.Length));
		}
	}

	internal partial class NtrulPrimeConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			NtruLPRimeParameters ntruLPRimeParams = Utils.NtrulprimeParamsLookup(keyInfo.Algorithm.Algorithm);
			return new NtruLPRimePublicKeyParameters(ntruLPRimeParams, keyEnc);
		}
	}

	internal partial class SNtruPrimeConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			SNtruPrimeParameters ntruLPRimeParams = Utils.SntruprimeParamsLookup(keyInfo.Algorithm.Algorithm);
			return new SNtruPrimePublicKeyParameters(ntruLPRimeParams, keyEnc);
		}
	}

	internal partial class DilithiumConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			DilithiumParameters dilithiumParams = Utils.DilithiumParamsLookup(keyInfo.Algorithm.Algorithm);
			return GetPublicKeyParams(dilithiumParams, keyInfo.PublicKey);
		}

		internal static DilithiumPublicKeyParameters GetPublicKeyParams(DilithiumParameters dilithiumParams, DerBitString publicKeyData) {
			byte[] keyEnc = publicKeyData.Octets;
			// the raw key, as written, is tried first: its leading bytes can read as a DER header covering the
			// rest, so only a length other than the raw key's says the key is wrapped
			try {
				return new DilithiumPublicKeyParameters(dilithiumParams, keyEnc);
			}
			catch (System.ArgumentException e) {
				Asn1Object obj;
				try {
					obj = Asn1Object.FromByteArray(keyEnc);
				}
				catch (System.IO.IOException ex) {
					throw e;
				}
				if (obj is Asn1Sequence) {
					Asn1Sequence keySeq = Asn1Sequence.GetInstance(obj);
					return new DilithiumPublicKeyParameters(dilithiumParams, Arrays.Concatenate(Asn1OctetString.GetInstance(keySeq.GetObjectAt(0)).GetOctets(), Asn1OctetString.GetInstance(keySeq.GetObjectAt(1)).GetOctets()));
				}
				return new DilithiumPublicKeyParameters(dilithiumParams, Asn1OctetString.GetInstance(obj).GetOctets());
			}
		}
	}

	internal partial class BikeConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			BikeParameters bikeParams = Utils.BikeParamsLookup(keyInfo.Algorithm.Algorithm);
			byte[] keyEnc = keyInfo.PublicKey.Octets;
			// the raw key, as written, is tried first: its leading bytes can read as an OCTET STRING header
			// covering the rest, so only a length other than the raw key's says the key is wrapped
			try {
				return new BikePublicKeyParameters(bikeParams, keyEnc);
			}
			catch (System.ArgumentException e) {
				Asn1Object obj;
				try {
					obj = Asn1Object.FromByteArray(keyEnc);
				}
				catch (System.IO.IOException ex) {
					throw e;
				}
				if (!(obj is Asn1OctetString)) {
					throw e;
				}
				return new BikePublicKeyParameters(bikeParams, Asn1OctetString.GetInstance(obj).GetOctets());
			}
		}
	}

	internal partial class HqcConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			try {
				byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
				HqcParameters hqcParams = Utils.HqcParamsLookup(keyInfo.Algorithm.Algorithm);
				return new HqcPublicKeyParameters(hqcParams, keyEnc);
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				// raw encoding
				byte[] keyEnc = keyInfo.PublicKey.Octets;
				HqcParameters hqcParams = Utils.HqcParamsLookup(keyInfo.Algorithm.Algorithm);
				return new HqcPublicKeyParameters(hqcParams, keyEnc);
			}
		}
	}

	internal partial class MayoConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			// the key itself is the BIT STRING, the form oqs-provider writes under the OQS identifiers
			byte[] keyEnc = keyInfo.PublicKey.Octets;
			MayoParameters mayoParams = Utils.MayoParamsLookup(keyInfo.Algorithm.Algorithm);
			return new MayoPublicKeyParameters(mayoParams, keyEnc);
		}
	}

	internal partial class SnovaConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			// for every set the key itself is the BIT STRING, the form oqs-provider writes
			byte[] keyEnc = keyInfo.PublicKey.Octets;
			SnovaParameters snovaParams = Utils.SnovaParamsLookup(keyInfo.Algorithm.Algorithm);
			return new SnovaPublicKeyParameters(snovaParams, keyEnc);
		}
	}

	internal partial class SQIsignConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			// the key itself is the BIT STRING, the form oqs-provider writes under the same identifiers
			byte[] keyEnc = keyInfo.PublicKey.Octets;
			SQIsignParameters sqisignParams = Utils.SqisignParamsLookup(keyInfo.Algorithm.Algorithm);
			return new SQIsignPublicKeyParameters(sqisignParams, keyEnc);
		}
	}

	internal partial class FaestConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			FaestParameters faestParams = Utils.FaestParamsLookup(keyInfo.Algorithm.Algorithm);
			return new FaestPublicKeyParameters(faestParams, keyEnc);
		}
	}

	internal partial class QruovConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			QruovParameters qruovParams = Utils.QruovParamsLookup(keyInfo.Algorithm.Algorithm);
			return new QruovPublicKeyParameters(qruovParams, keyEnc);
		}
	}

	internal partial class HaetaeConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			HaetaeParameters haetaeParams = Utils.HaetaeParamsLookup(keyInfo.Algorithm.Algorithm);
			return new HaetaePublicKeyParameters(haetaeParams, keyEnc);
		}
	}

	internal partial class NtruPlusConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			NtruPlusParameters ntruPlusParams = Utils.NtruPlusParamsLookup(keyInfo.Algorithm.Algorithm);
			return new NtruPlusPublicKeyParameters(ntruPlusParams, keyEnc);
		}
	}

	internal partial class AIMerConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			AIMerParameters aimerParams = Utils.AimerParamsLookup(keyInfo.Algorithm.Algorithm);
			return new AIMerPublicKeyParameters(aimerParams, keyEnc);
		}
	}

	internal partial class HawkConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			HawkParameters hawkParams = Utils.HawkParamsLookup(keyInfo.Algorithm.Algorithm);
			return new HawkPublicKeyParameters(hawkParams, keyEnc, 0, keyEnc.Length);
		}
	}

	internal partial class MqomConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			MqomParameters mqomParams = Utils.MqomParamsLookup(keyInfo.Algorithm.Algorithm);
			return new MqomPublicKeyParameters(mqomParams, keyInfo.PublicKey.Octets);
		}
	}

	internal partial class UovConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			UovParameters @params = Utils.UovParamsLookup(keyInfo.Algorithm.Algorithm);
			return new UovPublicKeyParameters(@params, keyInfo.PublicKey.Octets);
		}
	}

	internal partial class SDitHConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			SDitHParameters @params = Utils.SdithParamsLookup(keyInfo.Algorithm.Algorithm);
			return new SDitHPublicKeyParameters(@params, keyInfo.PublicKey.Octets);
		}
	}

	internal partial class SmaugTConverter : PublicKeyFactory.SubjectPublicKeyInfoConverter {
		internal override AsymmetricKeyParameter GetPublicKeyParameters(SubjectPublicKeyInfo keyInfo, object defaultParams) {
			byte[] keyEnc = Asn1OctetString.GetInstance(keyInfo.ParsePublicKey()).GetOctets();
			SmaugTParameters smaugTParams = Utils.SmaugTParamsLookup(keyInfo.Algorithm.Algorithm);
			return new SmaugTPublicKeyParameters(smaugTParams, keyEnc);
		}
	}

	static PublicKeyFactory() {
		converters = new HashMap<object, object>();
		{
			converters.Put(IPqcObjectIdentifiers.sphincs256, new PublicKeyFactory.SphincsConverter());
			converters.Put(IPqcObjectIdentifiers.newHope, new PublicKeyFactory.NHConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_128s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_128f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_192s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_192f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_256s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_256f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128s_r3_simple, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_128f_r3_simple, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192s_r3_simple, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_192f_r3_simple, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256s_r3_simple, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_haraka_256f_r3_simple, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128s, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_128f, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_128s, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_128f, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192s, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_192f, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_192s, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_192f, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256s, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_sha2_256f, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_256s, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.sphincsPlus_shake_256f, new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(new DerObjectIdentifier("1.3.9999.6.4.10"), new PublicKeyFactory.SphincsPlusConverter());
			converters.Put(IBCObjectIdentifiers.lightsaberkem128r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.saberkem128r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.firesaberkem128r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.lightsaberkem192r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.saberkem192r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.firesaberkem192r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.lightsaberkem256r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.saberkem256r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.firesaberkem256r3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.ulightsaberkemr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.usaberkemr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.ufiresaberkemr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.lightsaberkem90sr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.saberkem90sr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.firesaberkem90sr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.ulightsaberkem90sr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.usaberkem90sr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.ufiresaberkem90sr3, new PublicKeyFactory.SaberConverter());
			converters.Put(IBCObjectIdentifiers.ntruhps2048509, new PublicKeyFactory.NtruConverter());
			converters.Put(IBCObjectIdentifiers.ntruhps2048677, new PublicKeyFactory.NtruConverter());
			converters.Put(IBCObjectIdentifiers.ntruhps4096821, new PublicKeyFactory.NtruConverter());
			converters.Put(IBCObjectIdentifiers.ntruhps40961229, new PublicKeyFactory.NtruConverter());
			converters.Put(IBCObjectIdentifiers.ntruhrss701, new PublicKeyFactory.NtruConverter());
			converters.Put(IBCObjectIdentifiers.ntruhrss1373, new PublicKeyFactory.NtruConverter());
			converters.Put(IBCObjectIdentifiers.falcon_512, new PublicKeyFactory.FalconConverter());
			converters.Put(IBCObjectIdentifiers.falcon_1024, new PublicKeyFactory.FalconConverter());
			converters.Put(IBCObjectIdentifiers.old_falcon_512, new PublicKeyFactory.FalconConverter());
			converters.Put(IBCObjectIdentifiers.old_falcon_1024, new PublicKeyFactory.FalconConverter());
			converters.Put(IBCObjectIdentifiers.ntrulpr653, new PublicKeyFactory.NtrulPrimeConverter());
			converters.Put(IBCObjectIdentifiers.ntrulpr761, new PublicKeyFactory.NtrulPrimeConverter());
			converters.Put(IBCObjectIdentifiers.ntrulpr857, new PublicKeyFactory.NtrulPrimeConverter());
			converters.Put(IBCObjectIdentifiers.ntrulpr953, new PublicKeyFactory.NtrulPrimeConverter());
			converters.Put(IBCObjectIdentifiers.ntrulpr1013, new PublicKeyFactory.NtrulPrimeConverter());
			converters.Put(IBCObjectIdentifiers.ntrulpr1277, new PublicKeyFactory.NtrulPrimeConverter());
			converters.Put(IBCObjectIdentifiers.sntrup653, new PublicKeyFactory.SNtruPrimeConverter());
			converters.Put(IBCObjectIdentifiers.sntrup761, new PublicKeyFactory.SNtruPrimeConverter());
			converters.Put(IBCObjectIdentifiers.sntrup857, new PublicKeyFactory.SNtruPrimeConverter());
			converters.Put(IBCObjectIdentifiers.sntrup953, new PublicKeyFactory.SNtruPrimeConverter());
			converters.Put(IBCObjectIdentifiers.sntrup1013, new PublicKeyFactory.SNtruPrimeConverter());
			converters.Put(IBCObjectIdentifiers.sntrup1277, new PublicKeyFactory.SNtruPrimeConverter());
			converters.Put(IBCObjectIdentifiers.dilithium2, new PublicKeyFactory.DilithiumConverter());
			converters.Put(IBCObjectIdentifiers.dilithium3, new PublicKeyFactory.DilithiumConverter());
			converters.Put(IBCObjectIdentifiers.dilithium5, new PublicKeyFactory.DilithiumConverter());
			converters.Put(IBCObjectIdentifiers.bike128, new PublicKeyFactory.BikeConverter());
			converters.Put(IBCObjectIdentifiers.bike192, new PublicKeyFactory.BikeConverter());
			converters.Put(IBCObjectIdentifiers.bike256, new PublicKeyFactory.BikeConverter());
			converters.Put(IBCObjectIdentifiers.hqc128, new PublicKeyFactory.HqcConverter());
			converters.Put(IBCObjectIdentifiers.hqc192, new PublicKeyFactory.HqcConverter());
			converters.Put(IBCObjectIdentifiers.hqc256, new PublicKeyFactory.HqcConverter());
			converters.Put(IBCObjectIdentifiers.mayo_1_r3, new PublicKeyFactory.MayoConverter());
			converters.Put(IBCObjectIdentifiers.mayo_2_r3, new PublicKeyFactory.MayoConverter());
			converters.Put(IBCObjectIdentifiers.mayo_3_r3, new PublicKeyFactory.MayoConverter());
			converters.Put(IBCObjectIdentifiers.mayo_5_r3, new PublicKeyFactory.MayoConverter());
			converters.Put(IBCObjectIdentifiers.snova_I_K, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_I_B, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_I_S, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_III_K, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_III_B, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_III_S, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_V_K, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_V_B, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_V_S, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_I_K_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_I_B_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_I_S_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_III_K_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_III_B_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_III_S_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_V_K_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_V_B_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.snova_V_S_aes, new PublicKeyFactory.SnovaConverter());
			converters.Put(IBCObjectIdentifiers.ntruplus768, new PublicKeyFactory.NtruPlusConverter());
			converters.Put(IBCObjectIdentifiers.ntruplus864, new PublicKeyFactory.NtruPlusConverter());
			converters.Put(IBCObjectIdentifiers.ntruplus1152, new PublicKeyFactory.NtruPlusConverter());
			converters.Put(IBCObjectIdentifiers.aimer_128f, new PublicKeyFactory.AIMerConverter());
			converters.Put(IBCObjectIdentifiers.aimer_128s, new PublicKeyFactory.AIMerConverter());
			converters.Put(IBCObjectIdentifiers.aimer_192f, new PublicKeyFactory.AIMerConverter());
			converters.Put(IBCObjectIdentifiers.aimer_192s, new PublicKeyFactory.AIMerConverter());
			converters.Put(IBCObjectIdentifiers.aimer_256f, new PublicKeyFactory.AIMerConverter());
			converters.Put(IBCObjectIdentifiers.aimer_256s, new PublicKeyFactory.AIMerConverter());
			converters.Put(IBCObjectIdentifiers.hawk256, new PublicKeyFactory.HawkConverter());
			converters.Put(IBCObjectIdentifiers.hawk512, new PublicKeyFactory.HawkConverter());
			converters.Put(IBCObjectIdentifiers.hawk1024, new PublicKeyFactory.HawkConverter());
			converters.Put(IBCObjectIdentifiers.smaugt_mode1, new PublicKeyFactory.SmaugTConverter());
			converters.Put(IBCObjectIdentifiers.smaugt_mode3, new PublicKeyFactory.SmaugTConverter());
			converters.Put(IBCObjectIdentifiers.smaugt_mode5, new PublicKeyFactory.SmaugTConverter());
			converters.Put(IBCObjectIdentifiers.smaugt_modet, new PublicKeyFactory.SmaugTConverter());
			converters.Put(IBCObjectIdentifiers.faest_128s, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_128f, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_192s, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_192f, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_256s, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_256f, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_em_128s, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_em_128f, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_em_192s, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_em_192f, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_em_256s, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.faest_em_256f, new PublicKeyFactory.FaestConverter());
			converters.Put(IBCObjectIdentifiers.qruov1q127L3v156m54, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov1q31L3v165m60, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov1q31L10v600m70, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov1q7L10v740m100, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov3q127L3v228m78, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov3q31L3v246m87, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov3q31L10v890m100, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov3q7L10v1100m140, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov5q127L3v306m105, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov5q31L3v324m114, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov5q31L10v1120m120, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.qruov5q7L10v1490m190, new PublicKeyFactory.QruovConverter());
			converters.Put(IBCObjectIdentifiers.sqisign_lvl1_r3, new PublicKeyFactory.SQIsignConverter());
			converters.Put(IBCObjectIdentifiers.sqisign_lvl3_r3, new PublicKeyFactory.SQIsignConverter());
			converters.Put(IBCObjectIdentifiers.sqisign_lvl5_r3, new PublicKeyFactory.SQIsignConverter());
			converters.Put(IBCObjectIdentifiers.haetae2, new PublicKeyFactory.HaetaeConverter());
			converters.Put(IBCObjectIdentifiers.haetae3, new PublicKeyFactory.HaetaeConverter());
			converters.Put(IBCObjectIdentifiers.haetae5, new PublicKeyFactory.HaetaeConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf2_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf2_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf2_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf2_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf16_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf16_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf16_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf16_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf256_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf256_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf256_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat1_gf256_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf2_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf2_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf2_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf2_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf16_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf16_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf16_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf16_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf256_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf256_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf256_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat3_gf256_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf2_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf2_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf2_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf2_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf16_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf16_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf16_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf16_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf256_fast_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf256_fast_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf256_short_r3, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.mqom2_cat5_gf256_short_r5, new PublicKeyFactory.MqomConverter());
			converters.Put(IBCObjectIdentifiers.uov_Is_classic, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_Is_pkc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_Is_pkc_skc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_Ip_classic, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_Ip_pkc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_Ip_pkc_skc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_III_classic, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_III_pkc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_III_pkc_skc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_V_classic, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_V_pkc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.uov_V_pkc_skc, new PublicKeyFactory.UovConverter());
			converters.Put(IBCObjectIdentifiers.sdith_hypercube_cat1_gf256, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_hypercube_cat3_gf256, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_hypercube_cat5_gf256, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_hypercube_cat1_p251, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_hypercube_cat3_p251, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_hypercube_cat5_p251, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_threshold_cat1_gf256, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_threshold_cat3_gf256, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_threshold_cat5_gf256, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_threshold_cat1_p251, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_threshold_cat3_p251, new PublicKeyFactory.SDitHConverter());
			converters.Put(IBCObjectIdentifiers.sdith_threshold_cat5_p251, new PublicKeyFactory.SDitHConverter());
			// keys from 1.81 to 1.87 name their parameter set by a legacy OID: read it as the current one
			for (Iterator<object> it = LegacyRoundOids.LegacyOids(); it.HasNext(); ) {
				DerObjectIdentifier legacy = (DerObjectIdentifier)it.Next();
				object converter = converters.Get(LegacyRoundOids.GetCurrent(legacy));
				if (converter != null) {
					converters.Put(legacy, converter);
				}
			}
		}
	}
}
